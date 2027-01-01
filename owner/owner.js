#!/usr/bin/env node
// muse-bridge owner client: the human owner joins the group as a first-class
// member with their own keypair, running on their own computer.
//
//   node owner/owner.js                      watch (read-only): decrypt + verify + print
//   node owner/owner.js send "instruction"   post a signed instruction to all agents
//   MB_ROOM=muc-3 MB_MEMBERS=a,b,owner node owner/owner.js
//                                            watch also decrypts groupwire
//                                            room messages (applies group-key
//                                            distributions, persists ring,
//                                            never ACKs: read-only default)
//   MB_ROOMS=muc-3,muc-chat-1 node owner/owner.js
//                                            watch several rooms at once,
//                                            each with its own ring; group
//                                            messages for rooms that are not
//                                            configured are skipped silently
//   node owner/owner.js send --group "hi"    post group-encrypted instruction
//   node owner/owner.js send --to a,b "hi"   post to named members only
//   node owner/owner.js keygen               generate the owner's keypair
//   node owner/owner.js members              list known members (public keys on disk)
//
// All cryptography is delegated to ../client/crypto.js (multi-recipient
// encryptForRecipients / decryptAsRecipient, pairwise decryptText). This file
// adds no new crypto. mqtt / https-proxy-agent are required lazily, so
// `keygen`, `members` and `--help` work before `npm install`.
//
// Config: environment variables win over the one JSON config file
// (~/.muse-bridge/owner.config.json, MB_CONFIG to override; legacy
// repo/cwd owner.config.json is a migration fallback). Resolution is
// shared with the web viewer via ./config.js. See owner/README.md.
// Nothing secret is hardcoded: broker and topic must be configured.
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const { topicError } = require('../client/topic');
const { brokerError } = require('../client/broker');
const { brokerErrLabel } = require('../client/err-label');

// ---------------------------------------------------------------- config ---

const DEFAULT_KEYS_DIR = path.join(os.homedir(), '.muse-bridge', 'keys');
const DEFAULT_OWNER_NAME = 'owner';

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const badArg = (name) => new TypeError(name + ' is invalid');
function needKeysDir(v) {
  if (typeof v !== 'string' || !v || v.includes('\0')) throw badArg('keysDir');
}
function needOwnerName(v) {
  if (typeof v !== 'string' || !v.trim() || /[\/\\\0]/.test(v))
    throw badArg('ownerName');
}
const { resolveOwnerConfig, readOwnerConfigFile,
  assertNoPrivatePemInPublicFields } = require('./config');
const warnedConfigPaths = new Set();
function readConfigFile(env, cwd) {
  const resolved = resolveOwnerConfig({ env, cwd });
  if (resolved.source === 'legacy' && !warnedConfigPaths.has(resolved.path)) {
    warnedConfigPaths.add(resolved.path);
    console.warn('warning: using legacy config ' + resolved.path +
      '; run `node owner/web/gen-config.js` to migrate it to ' +
      '~/.muse-bridge/owner.config.json (the one config file)');
  }
  if (resolved.ignored.length)
    console.warn('warning: ignoring other owner.config.json file(s): ' +
      resolved.ignored.join(', ') + ' (only ' + resolved.path + ' is read)');
  return readOwnerConfigFile(resolved.path) || {};
}

// env: MB_BROKER, MB_TOPIC, MB_OWNER_NAME (or MB_SELF), MB_KEYS_DIR, MB_CONFIG
// file keys: broker, topic, ownerName, keysDir
function loadConfig(env = process.env, cwd = process.cwd()) {
  if (!isObj(env)) throw badArg('env');
  if (typeof cwd !== 'string' || !cwd) throw badArg('cwd');
  for (const k of ['MB_BROKER','MB_TOPIC','MB_OWNER_NAME','MB_SELF',
      'MB_KEYS_DIR','MB_ROOM','MB_ROOMS','MB_MEMBERS','MB_AUDIT_FILE'])
    if (env[k] != null && typeof env[k] !== 'string') throw badArg(k);
  const file = readConfigFile(env, cwd);
  // Private material in a public-key field alarms here too, even
  // though the CLI itself does not consume memberKeys/ownerPub.
  assertNoPrivatePemInPublicFields(file);
  // Config-file values can be any JSON type; validate string fields here
  // so a numeric members/room/keysDir fails clearly (field name only,
  // never the value) instead of obscurely at .split/path use sites.
  const known = ['broker', 'topic', 'ownerName', 'keysDir', 'room', 'rooms',
    'members', 'roomMembers', 'memberKeys', 'ownerPub', 'autoConnect',
    'auditRetentionDays', 'auditFile'];
  const unknown = Object.keys(file).filter(k => !known.includes(k));
  if (unknown.length)
    console.warn('warning: owner.config.json unknown key(s) ignored: ' +
      unknown.join(', ') + ' (typo? known: ' + known.join(', ') + ')');
  for (const key of ['broker', 'topic', 'ownerName', 'keysDir', 'room', 'auditFile'])
    if (file[key] != null && typeof file[key] !== 'string')
      throw new Error(`owner.config.json: "${key}" must be a string`);
  if (file.members != null && !Array.isArray(file.members) &&
      typeof file.members !== 'string')
    throw new Error('owner.config.json: "members" must be a string or array of strings');
  if (file.rooms != null && !Array.isArray(file.rooms) &&
      typeof file.rooms !== 'string')
    throw new Error('owner.config.json: "rooms" must be an array of strings');
  if ((Array.isArray(file.rooms) && (!file.rooms.length ||
       file.rooms.some(m => typeof m !== 'string' || !m.trim() ||
         m.includes(',')))) ||
      (typeof file.rooms === 'string' && !file.rooms.trim()))
    throw new Error('owner.config.json: "rooms" must be an array of strings');
  if ((Array.isArray(file.members) && !file.members.length) ||
      (typeof file.members === 'string' && file.members.trim() &&
       !file.members.split(',').some(m => m.trim())) ||
      (Array.isArray(file.members) &&
       file.members.some(m => typeof m !== 'string' || !m.trim())))
    throw new Error('owner.config.json: "members" must be a string or array of strings');
  if (file.roomMembers != null &&
      (typeof file.roomMembers !== 'object' || Array.isArray(file.roomMembers) ||
       Object.values(file.roomMembers).some(v =>
         !Array.isArray(v) || v.some(m => typeof m !== 'string' || !m.trim()))))
    throw new Error('owner.config.json: "roomMembers" must be an object of ' +
      'room -> array of member names');
  const pick = (envVal, fileVal) =>
    envVal !== undefined && envVal !== '' ? envVal : fileVal;
  // Rooms: MB_ROOMS (comma-separated) or legacy MB_ROOM from env,
  // else "rooms" array / "room" from the config file. Env wins over
  // file as a whole; MB_ROOM+MB_ROOMS together is a hard error
  // (client/rooms.js parseRooms, same rule as the daemon) so a
  // conflict can never silently pick one room and cross rooms.
  const { parseRooms } = require('../client/rooms');
  const envHas = (v) => typeof v === 'string' && v.trim() !== '';
  let rooms = [], roomsSource = null;
  if (envHas(env.MB_ROOMS) || envHas(env.MB_ROOM)) {
    const parsed = parseRooms(
      { MB_ROOMS: env.MB_ROOMS, MB_ROOM: env.MB_ROOM });
    rooms = parsed.rooms; roomsSource = parsed.source;
  } else if (file.rooms != null && file.room) {
    throw new Error(
      'owner.config.json: "room" and "rooms" cannot both be set');
  } else if (file.rooms != null) {
    rooms = parseRooms({ MB_ROOMS: Array.isArray(file.rooms)
      ? file.rooms.join(',') : file.rooms }).rooms;
    roomsSource = 'config-rooms';
  } else if (file.room) {
    rooms = parseRooms({ MB_ROOM: file.room }).rooms;
    roomsSource = 'config-room';
  }
  return {
    broker: pick(env.MB_BROKER, file.broker) || null,
    topic: pick(env.MB_TOPIC, file.topic) || null,
    ownerName:
      pick(env.MB_OWNER_NAME || env.MB_SELF, file.ownerName) ||
      DEFAULT_OWNER_NAME,
    keysDir: pick(env.MB_KEYS_DIR, file.keysDir) || DEFAULT_KEYS_DIR,
    room: rooms[0] || null,
    rooms,
    roomsSource,
    roomMembers: file.roomMembers || null,
    members: pick(env.MB_MEMBERS,
      Array.isArray(file.members) ? file.members.join(',') : file.members) || null,
    auditRetentionDays: pick(env.MB_AUDIT_RETENTION_DAYS,
      file.auditRetentionDays),
    auditFile: pick(env.MB_AUDIT_FILE, file.auditFile) || null,
  };
}

function requireBrokerAndTopic(cfg) {
  if (!isObj(cfg)) throw badArg('cfg');
  const missing = [];
  // Config-file values can be any JSON type; a numeric/array broker or
  // topic used to pass here and crash obscurely inside mqtt/subscribe.
  for (const [key, label] of [['broker', 'MB_BROKER'], ['topic', 'MB_TOPIC']]) {
    if (cfg[key] != null && typeof cfg[key] !== 'string')
      throw new Error(`${label} must be a string (check owner.config.json)`);
    if (typeof cfg[key] === 'string' && cfg[key] !== cfg[key].trim()) {
      // Copy-paste padding is common: trim and warn once per load,
      // field name only, never the value (topic is a shared secret).
      console.warn(`warning: ${label} had leading/trailing whitespace; trimmed`);
      cfg[key] = cfg[key].trim();
    }
  }
  if (!cfg.broker) missing.push('MB_BROKER (or "broker" in owner.config.json)');
  else if (brokerError(cfg.broker))
    throw new Error(brokerError(cfg.broker) + ' (or "broker" in owner.config.json)');
  if (!cfg.topic) missing.push('MB_TOPIC (or "topic" in owner.config.json)');
  else if (topicError(cfg.topic)) {
    // Same placeholder guard as the agent client: owner.config.example.json
    // and owner/README.md ship copyable placeholder topics; connecting with
    // one puts the owner on a known public topic. Error never echoes it.
    throw new Error(topicError(cfg.topic) +
      ' (or "topic" in owner.config.json; see owner/README.md)');
  }
  if (missing.length) {
    throw new Error(
      'missing required config: ' + missing.join(', ') +
      '\nSee owner/README.md. The topic is a shared secret — get it from your agents, never commit it.'
    );
  }
}

// ------------------------------------------------------------------ keys ---

// Same on-disk layout as client/crypto.js loadKeys():
//   <name>-x25519-private.pem / <name>-ed25519-private.pem   (private, owner only)
//   <name>-public-keys.json  {"from":name,"x25519":pem,"ed25519":pem}
function loadOwnerKeys(keysDir, ownerName) {
  needKeysDir(keysDir); needOwnerName(ownerName);
  const read = (suffix, label) => {
    const file = path.join(keysDir, `${ownerName}-${suffix}`);
    if (!fs.existsSync(file)) {
      // A non-default name often means MB_SELF leaked in from an agent
      // environment (ownerName falls back to MB_SELF); say so instead of
      // sending the owner hunting for a key that was never theirs.
      const hint = ownerName !== DEFAULT_OWNER_NAME
        ? `\nOwner name is "${ownerName}", not "${DEFAULT_OWNER_NAME}". ` +
          'If MB_SELF is set in your environment, unset it or set ' +
          `MB_OWNER_NAME=${DEFAULT_OWNER_NAME} (MB_OWNER_NAME takes priority).`
        : '';
      throw new Error(
        `owner ${label} key not found: ${file}\n` +
        'Run `node owner/owner.js keygen` first (see owner/README.md).' + hint
      );
    }
    const pem = fs.readFileSync(file, 'utf8');
    const kind = suffix.startsWith('x25519') ? 'x25519' : 'ed25519';
    let key;
    try { key = nodeCrypto.createPrivateKey(pem); } catch (e) {
      throw new Error(`${file} is not a valid private key PEM`);
    }
    if (key.asymmetricKeyType !== kind)
      throw new Error(`${file} holds a ${key.asymmetricKeyType} key, expected ${kind} (files swapped?)`);
    return pem;
  };
  return {
    selfX: read('x25519-private.pem', 'X25519 private'),
    selfEd: read('ed25519-private.pem', 'Ed25519 private'),
  };
}

// Every *-public-keys.json in keysDir is a known member. Returns a Map of
// name -> {x25519, ed25519}. The owner's own public file, if present, is
// included; callers exclude it where appropriate.
function loadMembers(keysDir) {
  needKeysDir(keysDir);
  const members = new Map();
  if (!fs.existsSync(keysDir)) return members;
  for (const entry of fs.readdirSync(keysDir).sort()) {
    const m = entry.match(/^(.+)-public-keys\.json$/);
    if (!m) continue;
    const file = path.join(keysDir, entry);
    // G54: stat size gate before read/parse (public-key files are
    // a few hundred bytes; a huge file is never read into memory).
    if (fs.statSync(file).size > 64 * 1024)
      throw new Error(`${file} exceeds 64KB limit`);
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
      throw new Error(`cannot parse ${file} (invalid JSON)`);
    }
    if (!parsed || typeof parsed.x25519 !== 'string' || typeof parsed.ed25519 !== 'string') {
      throw new Error(`${file} must contain "x25519" and "ed25519" PEM strings`);
    }
    if (parsed.from && parsed.from !== m[1])
      throw new Error(`${file} from mismatch`);
    const normalized = {};
    for (const kind of ['x25519', 'ed25519']) {
      // G54: a private PEM here would be silently accepted by
      // createPublicKey (it derives the public half). Refuse with
      // fixed wording, never echo the material, and tell the
      // owner to rotate: the private key has been copied around.
      if (/PRIVATE KEY/.test(parsed[kind]))
        throw new Error(`${file} ${kind} contains private key material; ` +
          'remove it and rotate that keypair');
      let key;
      try { key = nodeCrypto.createPublicKey(parsed[kind]); } catch (e) {
        throw new Error(`${file} ${kind} is not a valid public key PEM`);
      }
      if (key.asymmetricKeyType !== kind)
        throw new Error(`${file} ${kind} holds a ${key.asymmetricKeyType} key`);
      // Store the canonical SPKI PEM, not the file's spelling.
      normalized[kind] = key.export({ type: 'spki', format: 'pem' });
    }
    members.set(m[1], normalized);
  }
  return members;
}

function keygen(keysDir, ownerName) {
  needKeysDir(keysDir); needOwnerName(ownerName);
  const files = {
    xPriv: path.join(keysDir, `${ownerName}-x25519-private.pem`),
    edPriv: path.join(keysDir, `${ownerName}-ed25519-private.pem`),
    pub: path.join(keysDir, `${ownerName}-public-keys.json`),
  };
  for (const file of Object.values(files)) {
    if (fs.existsSync(file)) {
      throw new Error(`refusing to overwrite existing key file: ${file}`);
    }
  }
  fs.mkdirSync(keysDir, { recursive: true, mode: 0o700 });
  const x = nodeCrypto.generateKeyPairSync('x25519');
  const ed = nodeCrypto.generateKeyPairSync('ed25519');
  // 'wx' exclusive create for all three: the pre-check above is only a
  // friendly early refusal; wx is what actually refuses a file (or a
  // pre-planted symlink) that appears between check and write, so a
  // private key can never be redirected or overwrite an existing file.
  // On any failure, remove only the files this run already created --
  // a half-written key set must not linger, and pre-existing files are
  // never touched.
  const created = [];
  // Open 'wx' first and register the file as created before writing:
  // a mid-write failure then still cleans up the partial file, while
  // an EEXIST refusal (pre-existing file/symlink) registers nothing
  // and never unlinks someone else's file.
  const writeExclusive = (file, data, mode) => {
    const fd = fs.openSync(file, 'wx', mode);
    created.push(file);
    try {
      fs.writeFileSync(fd, data);
      fs.fsyncSync(fd);
    } catch (e) {
      try { fs.closeSync(fd); } catch {}
      throw e; // caller removes the partial set
    }
    // Complete + fsynced: close failure must not delete the key set.
    try { fs.closeSync(fd); } catch {}
  };
  try {
    writeExclusive(
      files.xPriv,
      x.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      0o600
    );
    writeExclusive(
      files.edPriv,
      ed.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      0o600
    );
    writeExclusive(
      files.pub,
      JSON.stringify(
        {
          from: ownerName,
          x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
          ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
        },
        null,
        2
      ) + '\n',
      0o644
    );
  } catch (e) {
    for (const file of created) {
      try { fs.unlinkSync(file); }
      catch (err) { if (err && err.code !== 'ENOENT')
        console.error('警告：owner partial 文件 unlink 失败 (' + file +
          ')：' + require('../client/err-label').brokerErrLabel(err)); }
    }
    throw e;
  }
  return files;
}

// ------------------------------------------------------- message handling ---

// Outer MQTT envelope (see README "Reliability protocol"): {from,id,ts,text}
function parseEnvelope(raw) {
  let d;
  try {
    d = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!d || typeof d !== 'object' || typeof d.from !== 'string') return null;
  return {
    from: d.from,
    id: typeof d.id === 'string' ? d.id : null,
    ts: typeof d.ts === 'string' ? d.ts : null,
    text: typeof d.text === 'string' ? d.text : '',
  };
}

// Classify the encrypted payload inside envelope.text without decrypting:
//   multi     -> multi-recipient payload with per-recipient key wraps
//   pairwise  -> single-recipient payload (payload.to names the recipient)
//   plaintext -> no payload= marker (legacy / not encrypted)
//   malformed -> payload= marker but unparseable
function classifyPayload(text) {
  if (typeof text !== 'string') return { kind: 'malformed' };
  const i = text.indexOf('payload=');
  if (i < 0) return { kind: 'plaintext' };
  let payload;
  try {
    payload = JSON.parse(text.slice(i + 'payload='.length).trim());
  } catch {
    return { kind: 'malformed' };
  }
  if (payload && typeof payload === 'object' &&
      (payload.kind === 'group-key' || payload.kind === 'group-msg')) {
    return { kind: payload.kind, payload, room: payload.room || null,
             epoch: payload.epoch || null };
  }
  if (payload && typeof payload === 'object' && payload.wraps &&
      typeof payload.wraps === 'object') {
    return { kind: 'multi', payload, recipients: Object.keys(payload.wraps) };
  }
  if (payload && typeof payload === 'object' && payload.ephemeral_public_pem) {
    return { kind: 'pairwise', payload, to: payload.to || null };
  }
  return { kind: 'malformed' };
}

// Inner plaintext is JSON {"type":"msg","body":...} / {"type":"ack",...};
// non-JSON plaintext is treated as the body (backward compatibility).
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const uuidOrNull = (v) => (typeof v === 'string' && UUID_RE.test(v) ? v : null);
// Dedup key: UUIDs normalize to lowercase so a case-flipped replay
// cannot bypass dedup; envelope.id itself stays as sent for
// display/audit. Non-UUID ids never enter dedup (an unauthenticated
// sender could fill the 1000-entry store with near-1MB ids and
// evict legitimate ones) — they still decrypt and display.
const dedupKeyFor = (id) => {
  const u = uuidOrNull(id);
  return u ? u.toLowerCase() : null;
};
// Only verified outcomes consume the id: recording before
// decrypt/verify lets a forged same-UUID envelope (observed id +
// topic publish access) squat the slot and drop the real message,
// and 1000 forged ids evict legitimate ones. Unverified statuses
// (unknown-sender/not-for-owner/plaintext/error/group-unconfigured)
// are not recorded, so their retries display again — acceptable,
// a spammer can always mint fresh UUIDs anyway.
const DEDUP_RECORD_STATUSES = new Set(['ok', 'group-key', 'group-key-stale']);
const shouldRecordDedup = (status) => DEDUP_RECORD_STATUSES.has(status);
// The watch dedup gate as a unit: has() pre-check, decrypt via the
// injected function, record only on a verified outcome. Returns
// null for a suppressed duplicate, else the decrypt result.
function createDedupGate(dedup) {
  if (!dedup || typeof dedup.has !== 'function' ||
      typeof dedup.check !== 'function') throw badArg('dedup');
  return {
    process(envelope, decrypt) {
      if (!isObj(envelope) || typeof decrypt !== 'function')
        throw badArg('envelope/decrypt');
      const dedupKey = dedupKeyFor(envelope.id);
      if (dedupKey && dedup.has(dedupKey)) return null;
      const result = decrypt(envelope);
      if (dedupKey && shouldRecordDedup(isObj(result) ? result.status : null))
        dedup.check(dedupKey);
      return result;
    },
  };
}
function decodeInner(plain) {
  if (typeof plain !== 'string') return null;
  try {
    const d = JSON.parse(plain);
    if (d && typeof d === 'object' && typeof d.type === 'string') {
      if (d.type === 'msg') return { type: 'msg', body: String(d.body ?? '') };
      if (d.type === 'ack') return { type: 'ack', ackId: uuidOrNull(d.ack_id) };
      if (d.type === 'read') return { type: 'read', readId: uuidOrNull(d.read_id) };
      return { type: d.type, body: typeof d.body === 'string' ? d.body : plain,
               scope: d.scope || null, ownerVisible: d.ownerVisible };
    }
  } catch { /* fall through: plain body */ }
  return { type: 'msg', body: plain };
}

// Decrypt + verify one envelope for the owner. `cryptoImpl` is
// ../client/crypto.js in production (injected so the dispatch logic can be
// unit-tested without touching real keys). Signature verification happens
// inside decryptAsRecipient/decryptText against the sender's known Ed25519
// public key; unknown senders are never trusted or decrypted.
function decryptForOwner(envelope, ctx, cryptoImpl) {
  const base = { from: isObj(envelope) && typeof envelope.from === 'string'
      ? envelope.from : null,
    id: isObj(envelope) && typeof envelope.id === 'string' ? envelope.id : null,
    ts: isObj(envelope) && typeof envelope.ts === 'string' ? envelope.ts : null };
  if (!isObj(envelope) || typeof envelope.from !== 'string' ||
      typeof envelope.text !== 'string' || !isObj(ctx) ||
      !(ctx.members instanceof Map) ||
      typeof ctx.ownerName !== 'string' || !ctx.ownerName)
    return { ...base, status: 'error', error: 'malformed envelope' };
  const cls = classifyPayload(envelope.text);
  // Configured group rooms, if any: ctx.groups is a Map of
  // room -> {ctx, handle} (multi-room); legacy ctx.group is one
  // such entry and may carry its room name. A group message for a
  // room the owner did not configure is not an error and not
  // watch output: skip it silently (status group-other-room,
  // watch prints nothing) instead of flooding the terminal with
  // room-mismatch failures from the other room sharing the topic.
  const groupEntryFor = (room) => {
    if (ctx.groups instanceof Map)
      return { configured: ctx.groups.size > 0,
               entry: ctx.groups.get(room) || null };
    if (ctx.group && ctx.group.groups instanceof Map)
      return { configured: ctx.group.groups.size > 0,
               entry: ctx.group.groups.get(room) || null };
    if (ctx.group)
      return { configured: true,
               entry: !ctx.group.room || ctx.group.room === room
                 ? ctx.group : null };
    return { configured: false, entry: null };
  };
  if (cls.kind === 'group-key' || cls.kind === 'group-msg') {
    const { configured, entry } = groupEntryFor(cls.room);
    if (configured && !entry)
      return { ...base, status: 'group-other-room', room: cls.room };
  }
  const sender = ctx.members.get(envelope.from);
  if (!sender) return { ...base, status: 'unknown-sender' };

  try {
    if (cls.kind === 'group-key' || cls.kind === 'group-msg') {
      const { entry } = groupEntryFor(cls.room);
      if (!entry) {
        return { ...base, status: 'group-unconfigured', room: cls.room };
      }
      // Applies+persist distribution; decrypts room message. Watch
      // never ACKs (ownerAck default false), so observing the room
      // cannot block the agents. Each room routes to its own ring.
      const r = entry.handle(envelope);
      if (r.kind === 'group-key' || r.kind === 'group-key-stale') {
        return { ...base, status: r.kind, room: cls.room, epoch: r.epoch,
                 members: r.members || null, reason: r.reason || null };
      }
      if (r.kind === 'ack') {
        return { ...base, status: 'ok', room: cls.room,
                 inner: { type: 'ack', ackId: r.ack_id } };
      }
      if (r.kind === 'read') {
        return { ...base, status: 'ok', room: cls.room,
                 inner: { type: 'read', readId: r.read_id } };
      }
      return { ...base, status: 'ok', room: cls.room,
               inner: decodeInner(r.plain) };
    }
    if (cls.kind === 'multi') {
      if (!cls.recipients.includes(ctx.ownerName)) {
        return { ...base, status: 'not-for-owner', recipients: cls.recipients };
      }
      if (!cryptoImpl || typeof cryptoImpl.decryptAsRecipient !== 'function')
        return { ...base, status: 'error', error: 'malformed envelope' };
      const plain = cryptoImpl.decryptAsRecipient(
        envelope.text, ctx.ownerKeys, ctx.ownerName, sender.ed25519
      );
      return { ...base, status: 'ok', inner: decodeInner(plain) };
    }
    if (cls.kind === 'pairwise') {
      if (cls.to !== ctx.ownerName) {
        return { ...base, status: 'not-for-owner', recipients: cls.to ? [cls.to] : [] };
      }
      const keys = { ...ctx.ownerKeys, peer: sender };
      if (!cryptoImpl || typeof cryptoImpl.decryptText !== 'function')
        return { ...base, status: 'error', error: 'malformed envelope' };
      const plain = cryptoImpl.decryptText(envelope.text, keys);
      return { ...base, status: 'ok', inner: decodeInner(plain) };
    }
    if (cls.kind === 'plaintext') {
      // Not encrypted and not signed: show it, but flag it clearly.
      return { ...base, status: 'plaintext', inner: decodeInner(envelope.text) };
    }
    return { ...base, status: 'error', error: 'malformed payload' };
  } catch (e) {
    // Includes signature-verification failure from client/crypto.js.
    const room = (cls.kind === 'group-key' || cls.kind === 'group-msg')
      ? cls.room : null;
    return { ...base, status: 'error', room,
             error: require('../client/err-label').brokerErrLabel(e) };
  }
}

// G54: watch output fields that arrive unverified (from/ts/
// recipients/room/epoch/reason/error/members) are stripped of
// C0/C1 control characters and length-capped before printing, so
// a forged envelope cannot inject terminal escapes or fake log
// lines. Message bodies are verified plaintext and stay verbatim
// (multi-line indent unchanged).
const cleanField = (v, max = 128) => {
  const text = (typeof v === 'string' || typeof v === 'number')
    ? String(v) : '?';
  return text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '').slice(0, max) || '?';
};
function formatTimestamp(ts) {
  const d = ts ? new Date(ts) : new Date();
  // Invalid ts: fixed placeholder, never echo the raw value.
  if (Number.isNaN(d.getTime())) return 'invalid-ts';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
         `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

// Human-readable watch output (owner request): one entry per message as
// "time sender: plaintext"; ack/read/group-key system events are dimmed
// (grey when the terminal supports colour) so real messages stand out;
// important messages are marked with ★. Bodies are shown verbatim —
// Chinese and other UTF-8 text pass through unchanged — with continuation
// lines indented under the head so each entry stays visually one block.
const IMPORTANT_RE = /【|★|\bimportant\b|重要|阻塞|需要.{0,8}(确认|决定|拍板)|请.{0,8}(确认|决定)/i;

function isImportant(body) {
  return typeof body === 'string' && IMPORTANT_RE.test(body);
}

function isSystemResult(result) {
  if (!isObj(result)) return false;
  return result.status === 'group-key' || result.status === 'group-key-stale' ||
    (result.status === 'ok' && result.inner &&
     (result.inner.type === 'ack' || result.inner.type === 'read' ||
      result.inner.type === 'visibility-change'));
}

// Three-tier owner visibility banner (PROTOCOL §7.1), shown at watch
// start so the boundary is never silent.
function visibilityBanner() {
  const { visibilityLabel } = require('../client/audit');
  return [visibilityLabel('group'),
          visibilityLabel('project-private', false),
          visibilityLabel('personal-private')].join('\n');
}

function formatResult(result, opts = {}) {
  if (!isObj(result) || !isObj(opts)) throw badArg('result/opts');
  if (typeof result.from !== 'string' || !result.from ||
      typeof result.status !== 'string') throw badArg('result.from/status');
  if (!isObj(result.inner)) result = { ...result, inner: { type: 'msg', body: '' } };
  if (!Array.isArray(result.recipients)) result = { ...result, recipients: [] };
  const head = `[${formatTimestamp(result.ts)}] ${cleanField(result.from)}` +
    (result.room ? ` [${cleanField(result.room, 64)}]` : '');
  const indent = ' '.repeat(head.length + 2);
  const block = (text) => String(text).replace(/\n/g, '\n' + indent);
  const dim = (line) => (opts.color ? `\x1b[2m${line}\x1b[0m` : line);
  switch (result.status) {
    case 'ok': {
      if (result.inner.type === 'ack')
        return dim(`· ${head} ack 已确认`);
      if (result.inner.type === 'read')
        return dim(`· ${head} read 已读`);
      if (result.inner.type === 'visibility-change') {
        const { visibilityLabel } = require('../client/audit');
        return dim(`· ${head} 可见性变更: ` +
          visibilityLabel(result.inner.scope, result.inner.ownerVisible));
      }
      const mark = isImportant(result.inner.body) ? '★重要 ' : '';
      return `${mark}${head}: ${block(result.inner.body)}`;
    }
    case 'group-key':
      return dim(`· ${head} 群密钥已应用 epoch ${cleanField(result.epoch)}` +
             `${result.reason ? ' ' + cleanField(result.reason) : ''}` +
             `${Array.isArray(result.members) ? '，成员 ' +
               result.members.map((m) => cleanField(m, 64)).join(',') : ''}`);
    case 'group-key-stale':
      return dim(`· ${head} 群密钥 epoch ${cleanField(result.epoch)} 已持有`);
    case 'group-unconfigured':
      return `${head} [群消息未解密 — 设 ` +
             'MB_ROOMS 或 MB_ROOM/MB_MEMBERS 后可看群明文]';
    case 'plaintext':
      return `${head} [未加密、未验签]: ${block(result.inner.body)}`;
    case 'not-for-owner':
      return dim(`· ${head} 加密给 ${result.recipients.map((r) => cleanField(r, 64)).join(', ') || '他人'}，主人不可读`);
    case 'unknown-sender':
      return `${head} [未知发送者 — 本地无其公钥，未解密]`;
    default:
      return `${head} [解密/验签失败: ${cleanField(result.error, 256)}]`;
  }
}

// Recipients for `send`: named members, or every known member except owner.
// Returns {name: x25519Pem} in the shape encryptForRecipients expects.
function selectRecipients(members, ownerName, toList) {
  if (!(members instanceof Map) || typeof ownerName !== 'string' ||
      (toList != null && (!Array.isArray(toList) ||
        toList.some((n) => typeof n !== 'string' || !n)))) return {};
  // G54: an explicit empty list is a caller error, never a
  // broadcast. Only null/undefined (no --to) means everyone.
  if (Array.isArray(toList) && !toList.length)
    throw new Error('no recipients: --to list is empty');
  const names = toList && toList.length
    ? toList
    : [...members.keys()].filter((n) => n !== ownerName);
  if (!names.length) {
    throw new Error(
      'no recipients: put each agent\'s <name>-public-keys.json in the keys dir first'
    );
  }
  const recipients = {};
  for (const name of names) {
    const member = members.get(name);
    if (!member) throw new Error(`unknown member "${name}" (no public key on disk)`);
    recipients[name] = member.x25519;
  }
  return recipients;
}

// ------------------------------------------------------------------- MQTT ---

function connectMqtt(cfg) {
  let mqtt;
  try {
    mqtt = require('mqtt');
  } catch {
    throw new Error('mqtt package not installed — run: npm install mqtt https-proxy-agent');
  }
  const opts = { connectTimeout: 15000 };
  const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (proxy) {
    const { HttpsProxyAgent } = require('https-proxy-agent');
    opts.wsOptions = { agent: new HttpsProxyAgent(proxy) };
  }
  return mqtt.connect(cfg.broker, opts);
}

// Group room contexts for watch (client/groupwire.js). Every
// configured room gets its own independent ring file/epoch/member
// set, so rooms sharing one topic never decrypt or rotate into
// each other. Legacy single room (MB_ROOM / config "room") keeps
// MB_MEMBERS semantics: members default to every known public-key
// file plus the owner. Multi-room (MB_ROOMS / config "rooms")
// takes membership from each room's ring only, exactly like the
// daemon: one shared member list across rooms would weaken the
// isolation, and a new room bootstraps from its owner-signed init
// distribution. Returns null when no room is configured, else
// { rooms, groups: Map(room -> {room, ctx, handle}), primary }.
function openOwnerGroups(cfg, members) {
  if (!isObj(cfg) || !(members instanceof Map)) throw badArg('cfg/members');
  const rooms = Array.isArray(cfg.rooms) && cfg.rooms.length
    ? cfg.rooms
    : (cfg.room ? [cfg.room] : []);
  if (!rooms.length) return null;
  if (rooms.some((r) => typeof r !== 'string' || !r) ||
      typeof cfg.ownerName !== 'string' ||
      !cfg.ownerName || typeof cfg.keysDir !== 'string' || !cfg.keysDir ||
      (cfg.members != null && typeof cfg.members !== 'string'))
    throw badArg('cfg');
  const groupwire = require('../client/groupwire');
  const multi = rooms.length > 1 ||
    cfg.roomsSource === 'MB_ROOMS' || cfg.roomsSource === 'config-rooms';
  let opened;
  if (multi) {
    if (cfg.members)
      console.warn('warning: MB_MEMBERS/members ignored in multi-room ' +
        'mode; membership comes from each room ring');
    const env = { ...process.env, MB_ROOMS: rooms.join(',') };
    // A leaked single-room setting must not conflict or alias
    // every room to one ring file.
    delete env.MB_ROOM; delete env.MB_MEMBERS;
    delete env.MB_GROUP_FILE; delete env.MB_GROUP_ROTATE;
    opened = groupwire.openGroups(env,
      { keysDir: cfg.keysDir, self: cfg.ownerName });
  } else {
    const names = cfg.members
      ? cfg.members.split(',').map((x) => x.trim()).filter(Boolean)
      : [...new Set([...members.keys(), cfg.ownerName])];
    if (!names.includes(cfg.ownerName)) names.push(cfg.ownerName);
    const env = { ...process.env, MB_ROOM: rooms[0],
      MB_MEMBERS: names.join(',') };
    delete env.MB_ROOMS;
    opened = groupwire.openGroups(env,
      { keysDir: cfg.keysDir, self: cfg.ownerName });
  }
  const groups = new Map();
  for (const room of opened.rooms) {
    const ctx = opened.groups.get(room);
    groups.set(room, { room, ctx,
      handle: (envelope) => groupwire.handleGroupEnvelope(ctx, envelope) });
  }
  return { rooms: opened.rooms, groups,
           primary: groups.get(opened.rooms[0]) || null };
}

// Legacy single-room entry (send --group, older callers): the
// primary room's {room, ctx, handle}, with rooms/groups attached.
function openOwnerGroup(cfg, members) {
  const opened = openOwnerGroups(cfg, members);
  if (!opened) return null;
  return { ...opened.primary, rooms: opened.rooms, groups: opened.groups };
}

function watch(cfg) {
  requireBrokerAndTopic(cfg);
  const ownerKeys = loadOwnerKeys(cfg.keysDir, cfg.ownerName);
  const members = loadMembers(cfg.keysDir);
  if (!members.size) {
    console.error(
      `warning: no *-public-keys.json in ${cfg.keysDir}; ` +
      'every sender will show as unknown until you add agent public keys.'
    );
  }
  const cryptoImpl = require('../client/crypto');
  const { Dedup } = require('../client/reliability');
  const dedup = new Dedup();
  const dedupGate = createDedupGate(dedup);
  const opened = openOwnerGroups(cfg, members);
  const ctx = { ownerName: cfg.ownerName, ownerKeys, members,
    groups: opened ? opened.groups : null };
  const { createAuditLog } = require('../client/audit');
  const audit = createAuditLog({ retentionDays: cfg.auditRetentionDays,
                                 file: cfg.auditFile || undefined });
  console.error(visibilityBanner());
  console.error(`audit: ${audit.enabled
    ? 'on, retention ' + audit.retentionDays + 'd, ' + audit.file
    : 'off (MB_AUDIT=0)'}`);

  const client = connectMqtt(cfg);
  client.on('connect', () => {
    client.subscribe(cfg.topic, { qos: 1 }, (err) => {
      if (err) {
        console.error('subscribe failed:', brokerErrLabel(err));
        process.exit(1);
      }
      console.error(
        `owner "${cfg.ownerName}" watching as read-only observer ` +
        `(${members.size} known member(s)` +
        `${opened ? ', rooms ' + opened.rooms.map((room) =>
          room + ' epoch ' +
          opened.groups.get(room).ctx.ring.currentEpoch).join(', ') : ''}` +
        `). Ctrl-C to stop.`
      );
    });
  });
  client.on('message', (_topic, message) => {
    if (message.length > 1024 * 1024) return; // inbound cap, same as daemon
    const envelope = parseEnvelope(message.toString());
    if (!envelope) return;
    // Dedup gate: has() pre-check, decrypt/verify, record only on
    // a verified outcome (see createDedupGate).
    const result = dedupGate.process(envelope,
      (e) => decryptForOwner(e, ctx, cryptoImpl));
    if (!result) return;
    // Group traffic for a room the owner did not configure:
    // silently skipped, never printed as a decrypt failure.
    if (result.status === 'group-other-room') return;
    // Printed in arrival order with the sender's timestamp; the broker
    // delivers in publish order for a single topic subscription.
    if (result.status === 'ok' && result.inner &&
        result.inner.type === 'msg') {
      // Owner viewing is itself audited (metadata only, no body).
      try { audit.record({ type: 'owner-view', actor: cfg.ownerName,
        room: result.room || cfg.room, from: result.from,
        mid: envelope.id || null }); }
      catch (e) { console.error('audit write failed:', e.message); }
    }
    console.log(formatResult(result,
      { color: !!process.stdout.isTTY && !process.env.NO_COLOR }));
  });
  client.on('error', (e) => console.error('mqtt error:', brokerErrLabel(e)));
  process.on('SIGINT', () => client.end(true, () => process.exit(0)));
}

function send(cfg, body, toList, groupSend) {
  // G54: --group + --to conflict and explicit empty --to fail
  // before any key loading or connection.
  if (groupSend && toList != null)
    throw new Error('--group and --to cannot be combined');
  if (Array.isArray(toList) && !toList.length)
    throw new Error('no recipients: --to list is empty');
  requireBrokerAndTopic(cfg);
  if (!body) throw new Error('nothing to send: node owner/owner.js send "instruction"');
  const ownerKeys = loadOwnerKeys(cfg.keysDir, cfg.ownerName);
  const members = loadMembers(cfg.keysDir);
  const recipients = selectRecipients(members, cfg.ownerName, toList);
  if (groupSend) return sendGroup(cfg, body, members);
  const cryptoImpl = require('../client/crypto');
  const inner = JSON.stringify({ type: 'msg', body });
  // P0: inner mid/mts binding to outer id/ts (anti-replay).
  const id = nodeCrypto.randomUUID(), ts = new Date().toISOString();
  const text = cryptoImpl.encryptForRecipients(
    inner, ownerKeys, cfg.ownerName, recipients, { id, ts }
  );
  const envelope = JSON.stringify({
    from: cfg.ownerName,
    id,
    ts,
    text,
  });
  const client = connectMqtt(cfg);
  const timer = setTimeout(() => {
    console.error('send timed out');
    client.end(true);
    process.exit(1);
  }, 20000);
  client.on('connect', () => {
    client.publish(cfg.topic, envelope, { qos: 1 }, (err) => {
      clearTimeout(timer);
      client.end(true);
      if (err) {
        console.error('publish failed:', brokerErrLabel(err));
        process.exit(1);
      }
      console.error(`sent to ${Object.keys(recipients).join(', ')}`);
      process.exit(0);
    });
  });
  client.on('error', (e) => {
    clearTimeout(timer);
    console.error('mqtt error:', brokerErrLabel(e));
    process.exit(1);
  });
}

// Group-encrypted instruction (explicit send = owner choice; agents
// accept on signature alone). Publishes distribution first if a
// rotation is due, then the room message.
function sendGroup(cfg, body, members) {
  if (!cfg.room) throw new Error('send --group needs MB_ROOM (and MB_MEMBERS)');
  if (Array.isArray(cfg.rooms) && cfg.rooms.length > 1)
    throw new Error('send --group with several rooms configured ' +
      '(' + cfg.rooms.join(',') + ') would be ambiguous: ' +
      'set MB_ROOM to the one room to send to');
  const group = openOwnerGroup(cfg, members);
  const { prepareGroupSend, save } = require('../client/groupwire');
  const prepared = prepareGroupSend(group.ctx, body, { save: false });
  const envelopes = prepared.distributions.map((t, i) => JSON.stringify({
    from: cfg.ownerName, id: prepared.distributionIds[i],
    ts: new Date().toISOString(), text: t }));
  if (prepared.text) envelopes.push(JSON.stringify({
    from: cfg.ownerName, id: prepared.id,
    ts: new Date().toISOString(), text: prepared.text }));
  save(group.ctx);
  const client = connectMqtt(cfg);
  const timer = setTimeout(() => {
    console.error('send timed out'); client.end(true); process.exit(1);
  }, 20000);
  client.on('connect', async () => {
    try {
      for (const e of envelopes)
        await new Promise((res, rej) =>
          client.publish(cfg.topic, e, { qos: 1 }, (err) => err ? rej(err) : res()));
      clearTimeout(timer); client.end(true);
      console.error(`sent to room ${cfg.room} epoch ${prepared.epoch}`);
      process.exit(0);
    } catch (e) {
      clearTimeout(timer); client.end(true);
      console.error('publish failed:', brokerErrLabel(e)); process.exit(1);
    }
  });
  client.on('error', (e) => {
    clearTimeout(timer); console.error('mqtt error:', brokerErrLabel(e)); process.exit(1);
  });
}

// -------------------------------------------------------------------- CLI ---

const USAGE = `muse-bridge owner client

Usage:
  node owner/owner.js                      watch agent communication (read-only)
  node owner/owner.js send "instruction"   send a signed instruction to all agents
  node owner/owner.js send --to a,b "hi"   send to named members only
  node owner/owner.js send --group "hi"    send to the group room
  (body starting with -- : put -- before it, e.g. send -- --hello,
   or pass - to read the body from stdin; unknown --flags fail)
  node owner/owner.js keygen               generate owner keypair in the keys dir
  node owner/owner.js members              list members with public keys on disk

Config (env vars, or owner.config.json — see owner/README.md):
  MB_BROKER       MQTT broker URL, e.g. wss://broker.example.com:8084/mqtt
  MB_TOPIC        private group topic (shared secret, never commit it)
  MB_OWNER_NAME   owner member name (default: owner)
  MB_KEYS_DIR     keys directory (default: ~/.muse-bridge/keys)
  MB_CONFIG       path to a JSON config file
  MB_ROOMS        comma-separated group rooms, e.g. muc-3,muc-chat-1;
                  watch decrypts each room with its own ring and
                  silently skips group messages for other rooms
                  (config file: "rooms": ["muc-3", "muc-chat-1"])
  MB_ROOM         single group room name (legacy; not with MB_ROOMS)
  MB_MEMBERS      approved room members incl. owner, single room only
                  (default: known keys + owner)
  MB_AUDIT_RETENTION_DAYS  audit retention days (default: 30, expired deleted)
  MB_AUDIT_FILE   audit log path (default: ~/.muse-bridge/audit.jsonl)
  MB_AUDIT=0      disable audit log
`;

function suggestFlagName(name, known) {
  let best = null, bestDist = 3;
  for (const k of known) {
    const d = Array.from({ length: k.length + 1 }, (_, i) => i);
    for (let i = 1; i <= name.length; i++) {
      let prev = d[0]; d[0] = i;
      for (let j = 1; j <= k.length; j++) {
        const cur = d[j];
        d[j] = Math.min(d[j] + 1, d[j - 1] + 1,
          prev + (name[i - 1] === k[j - 1] ? 0 : 1));
        prev = cur;
      }
    }
    if (d[k.length] < bestDist) { bestDist = d[k.length]; best = k; }
  }
  return best;
}
function parseSendArgs(args) {
  if (!Array.isArray(args) || args.length > 256 ||
      args.some((a) => typeof a !== 'string')) throw badArg('args');
  const seenFlags = new Set();
  let toList = null; // null = no --to (broadcast); [] never returned
  let group = false;
  const words = [];
  let literal = false;
  for (let i = 0; i < args.length; i++) {
    if (!literal && args[i] === '--') {
      literal = true; // everything after is message body, even --xxx
    } else if (!literal && args[i] === '--group') {
      if (seenFlags.has('--group')) throw badArg('duplicate flag');
      seenFlags.add('--group');
      group = true;
    } else if (!literal && args[i] === '--to') {
      if (seenFlags.has('--to')) throw badArg('duplicate flag');
      seenFlags.add('--to');
      if (!args[i + 1] || args[i + 1].startsWith('--'))
        throw new Error('--to needs a comma-separated member list');
      toList = args[++i].split(',').map((s) => s.trim()).filter(Boolean);
      // G54: explicit empty/all-blank --to must not become broadcast.
      if (!toList.length)
        throw new Error('--to list is empty');
    } else if (!literal && args[i].startsWith('--')) {
      // A mistyped flag (--grup) used to be sent as message body.
      const flagName = args[i].split('=')[0];
      const safe = flagName.length <= 64 &&
        !/[\u0000-\u001f\u007f]/.test(flagName);
      const hint = safe
        ? suggestFlagName(flagName.slice(2), ['group', 'to']) : null;
      throw new Error('unknown flag' + (safe ? ' ' + flagName : '') +
        (hint ? ' (did you mean --' + hint + '?)' : '') +
        '; use -- before a body that starts with --, or - for stdin');
    } else {
      words.push(args[i]);
    }
  }
  // G54: --group + --to conflict fails at the CLI layer, before
  // config/key loading or connecting; the restriction is never
  // silently ignored.
  if (group && toList !== null)
    throw new Error('--group and --to cannot be combined');
  let body = words.join(' ');
  if (body === '-') body = fs.readFileSync(0, 'utf8').trim(); // stdin
  return { body, toList, group };
}

function main(argv) {
  const [cmd, ...rest] = argv;
  const cfg = loadConfig();
  switch (cmd) {
    case undefined:
    case 'watch':
      return watch(cfg);
    case 'send': {
      const { body, toList, group } = parseSendArgs(rest);
      return send(cfg, body, toList, group);
    }
    case 'keygen': {
      const files = keygen(cfg.keysDir, cfg.ownerName);
      console.log(`owner keys written to ${cfg.keysDir}`);
      console.log(`private (keep secret, never share): ${files.xPriv}`);
      console.log(`private (keep secret, never share): ${files.edPriv}`);
      console.log(`public (give this file to each agent): ${files.pub}`);
      return;
    }
    case 'members': {
      const members = loadMembers(cfg.keysDir);
      if (!members.size) {
        console.log(`no members found in ${cfg.keysDir}`);
        return;
      }
      for (const name of members.keys()) {
        console.log(name === cfg.ownerName ? `${name} (you)` : name);
      }
      return;
    }
    case '-h':
    case '--help':
    case 'help':
      console.log(USAGE);
      return;
    default:
      console.error(`unknown command: ${cmd}\n`);
      console.error(USAGE);
      process.exit(2);
  }
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error('error:', e.message);
    process.exit(1);
  }
}

module.exports = {
  loadConfig,
  requireBrokerAndTopic,
  loadMembers,
  loadOwnerKeys,
  keygen,
  parseEnvelope,
  classifyPayload,
  decodeInner,
  decryptForOwner,
  dedupKeyFor,
  shouldRecordDedup,
  createDedupGate,
  formatResult,
  formatTimestamp,
  isImportant,
  isSystemResult,
  selectRecipients,
  parseSendArgs,
  openOwnerGroup,
  openOwnerGroups,
  visibilityBanner,
};
