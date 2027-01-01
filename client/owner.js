// muse-bridge owner observer client.
//
// The human owner is a first-class group member with their own keypair,
// running on the owner's own computer. Agents encrypt each message also
// to the owner (crypto.js encryptForRecipients), so the owner can view
// agent-to-agent traffic end-to-end decrypted, while non-members only
// ever see ciphertext.
//
//   join  generate (first time) or load the owner's X25519 + Ed25519
//         keypair. Private keys stay in the local keys dir (0600) and
//         must never be shared; only <name>-public-keys.json is given
//         to the agents so they can wrap messages for the owner.
//   view  decrypt a multi-recipient message addressed to the owner
//         (raw "payload=..." string or the MQTT JSON envelope), after
//         verifying the sender's Ed25519 signature against the
//         sender's <sender>-public-keys.json in the keys dir.
//         `view --listen` subscribes to the channel and prints each
//         decryptable message live; it never publishes (no ACKs), so
//         observing cannot disturb the agents.
//   send  post an instruction as the owner: encryptForRecipients to the
//         named members (+ the owner, so the owner can re-read their
//         own messages), signed with the owner's Ed25519 key.
//         READ-ONLY BY DEFAULT: sending is refused unless explicitly
//         enabled with allowSend:true (library) / --allow-send (CLI).
//
// Keys dir: --keys-dir / MB_OWNER_KEYS_DIR / MB_KEYS_DIR, default
// ~/.muse-bridge/keys. Keep it local and unshared (NOT a synced/shared
// folder): copy each agent's *-public-keys.json into it, share only the
// owner's *-public-keys.json out of it.
// Owner name: --name / MB_OWNER, default "owner".
// Transport (view --listen / send publish only): MB_TOPIC (required,
// private), MB_BROKER (optional). `send --dry-run` prints the envelope
// instead of publishing. The mqtt package is required lazily so the
// library and tests work without it installed.
//
// Library use:
//   const {joinOwner, viewMessage, sendMessage} = require('./owner');
//   joinOwner({keysDir});                       // create or load identity
//   viewMessage(wireOrEnvelope, {keysDir, sender:'mua'}); // -> {from, text}
//   sendMessage('...', {keysDir, recipients:['mua','miumiu'],
//                       allowSend:true});       // -> MQTT envelope object
const c = require('crypto'), fs = require('fs'), os = require('os'), path = require('path');
const {encryptForRecipients, decryptAsRecipient, loadPrivate, loadPeerPublic, checkName} = require('./crypto');
const {writeTmpExclusiveDurable, warnUnlink} = require('./atomic');
const {Dedup} = require('./reliability');

// Open 'wx' first and register the file as created before writing
// (same口径 as owner/keygen): a mid-write failure still cleans up the
// partial file, while an EEXIST refusal (pre-existing file/symlink)
// registers nothing and never unlinks someone else's file.
function writeExclusive(file, data, mode, created) {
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
}

// Direct-call guards (G21): identity/action surfaces throw a clear
// TypeError on malformed opts instead of deep property errors or
// silently falling back to the default identity/keys dir.
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
function requireOpts(opts, fn) {
  if (!isObj(opts)) throw new TypeError(fn + ' opts 必须是对象');
  if (opts.name !== undefined && typeof opts.name !== 'string')
    throw new TypeError(fn + ' opts.name 必须是字符串');
  if (opts.keysDir !== undefined && typeof opts.keysDir !== 'string')
    throw new TypeError(fn + ' opts.keysDir 必须是字符串');
  return opts;
}
const envStr = (v) => typeof v === 'string' && v ? v : null;
function resolveKeysDir(dir) {
  if (dir !== undefined && typeof dir !== 'string')
    throw new TypeError('keysDir 必须是字符串');
  const d = dir || envStr(process.env.MB_OWNER_KEYS_DIR) ||
    envStr(process.env.MB_KEYS_DIR) ||
    path.join(os.homedir(), '.muse-bridge', 'keys');
  return path.resolve(d.replace(/^~(?=\/)/, os.homedir()));
}
function ownerName(name) {
  // Non-string truthy is a caller bug: never default the identity.
  if (name !== undefined && name !== null && name !== '' &&
      typeof name !== 'string')
    throw new TypeError('owner name 必须是字符串');
  return checkName(name || envStr(process.env.MB_OWNER) || 'owner');
}
function keyPaths(dir, name) {
  return {
    xPriv: path.join(dir, name + '-x25519-private.pem'),
    edPriv: path.join(dir, name + '-ed25519-private.pem'),
    pub: path.join(dir, name + '-public-keys.json'),
  };
}
function publicFromPrivate(pem) {
  return c.createPublicKey(c.createPrivateKey(pem)).export({type: 'spki', format: 'pem'});
}

// Load an existing identity; throws if absent or inconsistent. Never
// overwrites: a mismatched/partial key set means something is wrong and
// silently minting a new identity would lock the owner out of history.
function loadOwner(opts = {}) {
  requireOpts(opts, 'loadOwner');
  const name = ownerName(opts.name), dir = resolveKeysDir(opts.keysDir), p = keyPaths(dir, name);
  const hasX = fs.existsSync(p.xPriv), hasEd = fs.existsSync(p.edPriv), hasPub = fs.existsSync(p.pub);
  if (!hasX && !hasEd && !hasPub) throw new Error('owner identity not found in ' + dir + '; run join first');
  if (!hasX || !hasEd) throw new Error('incomplete owner identity in ' + dir + ' (missing private key); refusing to regenerate');
  const selfX = loadPrivate(dir, name, 'x25519'), selfEd = loadPrivate(dir, name, 'ed25519');
  const derived = {from: name, x25519: publicFromPrivate(selfX), ed25519: publicFromPrivate(selfEd)};
  let publicKeys = derived;
  if (hasPub) {
    try { publicKeys = JSON.parse(fs.readFileSync(p.pub, 'utf8')); }
    catch (e) { throw new Error('cannot parse ' + p.pub + ' (invalid JSON)'); }
    if (!isObj(publicKeys) ||
        (publicKeys.from !== undefined && publicKeys.from !== name) ||
        publicKeys.x25519 !== derived.x25519 || publicKeys.ed25519 !== derived.ed25519)
      throw new Error(p.pub + ' does not match the owner private keys; refusing to use it');
  } else {
    // Recover the lost public file atomically: durable exclusive tmp,
    // then link into place (link refuses EEXIST, so a pub that
    // appeared meanwhile is never overwritten and no partial pub can
    // linger to wedge the next load). On EEXIST, verify the winner.
    const tmp = writeTmpExclusiveDurable(p.pub,
      JSON.stringify(derived, null, 2) + '\n', 0o644);
    try {
      fs.linkSync(tmp, p.pub);
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      try { publicKeys = JSON.parse(fs.readFileSync(p.pub, 'utf8')); }
      catch (err) { throw new Error('cannot parse ' + p.pub + ' (invalid JSON)'); }
      if (!isObj(publicKeys) ||
          (publicKeys.from !== undefined && publicKeys.from !== name) ||
          publicKeys.x25519 !== derived.x25519 || publicKeys.ed25519 !== derived.ed25519)
        throw new Error(p.pub + ' does not match the owner private keys; refusing to use it');
    } finally {
      try { fs.unlinkSync(tmp); }
      catch (err) { warnUnlink(tmp, err, 'owner pub tmp 文件'); }
    }
  }
  return {name, keysDir: dir, created: false, publicKeys, publicKeysPath: p.pub, keys: {selfX, selfEd}};
}

// join: load the owner's keypair if present, otherwise generate one.
function joinOwner(opts = {}) {
  // Validate identity/dir before anything touches disk.
  requireOpts(opts, 'joinOwner');
  const name = ownerName(opts.name), dir = resolveKeysDir(opts.keysDir), p = keyPaths(dir, name);
  if (fs.existsSync(p.xPriv) || fs.existsSync(p.edPriv) || fs.existsSync(p.pub)) return loadOwner(opts);
  fs.mkdirSync(dir, {recursive: true, mode: 0o700});
  const x = c.generateKeyPairSync('x25519'), ed = c.generateKeyPairSync('ed25519');
  const publicKeys = {
    from: name,
    x25519: x.publicKey.export({type: 'spki', format: 'pem'}),
    ed25519: ed.publicKey.export({type: 'spki', format: 'pem'}),
  };
  // 'wx': fail rather than overwrite if a key appeared in the meantime.
  // Any failure removes only the files this run created: a partial
  // set left behind would make loadOwner report incomplete forever.
  const created = [];
  try {
    writeExclusive(p.xPriv, x.privateKey.export({type: 'pkcs8', format: 'pem'}), 0o600, created);
    writeExclusive(p.edPriv, ed.privateKey.export({type: 'pkcs8', format: 'pem'}), 0o600, created);
    writeExclusive(p.pub, JSON.stringify(publicKeys, null, 2) + '\n', 0o644, created);
  } catch (e) {
    for (const file of created) {
      try { fs.unlinkSync(file); }
      catch (err) { warnUnlink(file, err, 'owner partial 文件'); }
    }
    throw e;
  }
  return {...loadOwner(opts), created: true};
}

function loadPublicKeys(keysDir, name) {
  checkName(name);
  return loadPeerPublic(resolveKeysDir(keysDir), name);
}

// Accept a raw "payload=..." wire string, an MQTT envelope object
// {from,id,ts,text}, or that envelope as a JSON string.
function parseWire(input) {
  if (typeof input !== 'string' && !isObj(input))
    throw new TypeError('viewMessage input 必须是字符串或 envelope 对象');
  let wire = input, envelopeFrom;
  if (input && typeof input === 'object') { wire = input.text; envelopeFrom = input.from; }
  else if (typeof input === 'string' && input.trim().startsWith('{')) {
    try { const d = JSON.parse(input); if (d && typeof d.text === 'string') { wire = d.text; envelopeFrom = d.from; } }
    catch (e) { /* not JSON; fall through to payload check below */ }
  }
  if (typeof wire !== 'string' || wire.indexOf('payload=') < 0)
    throw new Error('not an encrypted muse-bridge payload');
  let payload;
  try { payload = JSON.parse(wire.slice(wire.indexOf('payload=') + 8).trim()); }
  catch (e) { throw new Error('cannot parse payload (invalid JSON)'); }
  if (!isObj(payload)) throw new Error('cannot parse payload (not an object)');
  return {wire, payload, envelopeFrom};
}

// view: verify the sender signature and decrypt as the owner recipient.
function viewMessage(input, opts = {}) {
  requireOpts(opts, 'viewMessage');
  if (opts.sender !== undefined && typeof opts.sender !== 'string')
    throw new TypeError('viewMessage opts.sender 必须是字符串');
  if (opts.senderEd25519Pem !== undefined &&
      typeof opts.senderEd25519Pem !== 'string')
    throw new TypeError('viewMessage opts.senderEd25519Pem 必须是字符串');
  const owner = loadOwner(opts);
  const {wire, payload, envelopeFrom} = parseWire(input);
  const rawSender = opts.sender || payload.from || envelopeFrom;
  if (!rawSender) throw new Error('sender unknown; pass sender / --sender');
  const sender = checkName(rawSender);
  if (payload.from && payload.from !== sender)
    throw new Error('sender mismatch (payload from field)');
  if (!isObj(payload.wraps) || !payload.wraps[owner.name])
    throw new Error('owner "' + owner.name + '" is not a recipient of this message');
  const senderEd = opts.senderEd25519Pem || loadPublicKeys(owner.keysDir, sender).ed25519;
  const text = decryptAsRecipient(wire, owner.keys, owner.name, senderEd);
  return {from: sender, text};
}

// send: build a signed multi-recipient envelope as the owner.
// Read-only by default: refuses unless opts.allowSend === true.
// recipients: array of member names (public keys loaded from keys dir)
// or a {name: x25519Pem} map. The owner is always added as a recipient.
function sendMessage(text, opts = {}) {
  requireOpts(opts, 'sendMessage');
  if (typeof text !== 'string')
    throw new TypeError('sendMessage text 必须是字符串');
  if (opts.allowSend !== true)
    throw new Error('owner is read-only by default; pass allowSend:true / --allow-send to send');
  const owner = loadOwner(opts);
  let recipients = {};
  if (Array.isArray(opts.recipients)) {
    for (const name of opts.recipients) recipients[checkName(name)] = loadPublicKeys(owner.keysDir, name).x25519;
  } else if (opts.recipients && typeof opts.recipients === 'object') {
    for (const [name, pem] of Object.entries(opts.recipients)) recipients[checkName(name)] = pem;
  }
  if (!Object.keys(recipients).length) throw new Error('no recipients; pass recipients / --to name[,name...]');
  // Owner is always added (re-read own messages); listing the owner
  // among recipients is allowed and collapses to the same wrap.
  recipients[owner.name] = owner.publicKeys.x25519;
  // P0: bind inner mid/mts to the outer envelope id/ts, else the
  // instruction can be replayed forever under a fresh id.
  const id = c.randomUUID(), ts = new Date().toISOString();
  const wire = encryptForRecipients(text, owner.keys, owner.name, recipients, {id, ts});
  return {from: owner.name, id, ts, text: wire};
}

// Publish one envelope over MQTT/WSS (same transport as client/send.js).
function publishMessage(envelope, opts = {}) {
  requireOpts(opts, 'publishMessage');
  if (!isObj(envelope))
    throw new TypeError('publishMessage envelope 必须是对象');
  const topic = opts.topic || process.env.MB_TOPIC;
  const _te = require('./topic').topicError(topic); if (_te) return Promise.reject(new Error(_te));
  const mqtt = require('mqtt'); // lazy: library/tests need no mqtt install
  const connOpts = {connectTimeout: 15000};
  if (process.env.HTTPS_PROXY) {
    const {HttpsProxyAgent} = require('https-proxy-agent');
    connOpts.wsOptions = {agent: new HttpsProxyAgent(process.env.HTTPS_PROXY)};
  }
  return new Promise((resolve, reject) => {
    const client = mqtt.connect(require('./broker').resolveBrokerOrExit(process.env, opts.broker), connOpts);
    const timer = setTimeout(() => { client.end(true); reject(new Error('publish timed out')); }, 20000);
    client.on('connect', () => client.publish(topic, JSON.stringify(envelope), {qos: 1}, err => {
      clearTimeout(timer); client.end(true); err ? reject(new Error('publish failed (' + require('./err-label').brokerErrLabel(err) + ')')) : resolve(envelope);
    }));
    client.on('error', e => { clearTimeout(timer); client.end(true); reject(new Error('broker 连接错误（' + require('./err-label').brokerErrLabel(e) + '，检查 MB_BROKER/代理）')); });
  });
}

// Dedup gate for view --listen, same口径 as owner watch/web shell:
// has() pre-check, record only after viewMessage verifies+decrypts
// (it throws on unverified/not-recipient), UUID keys lowercase,
// non-UUID ids never enter the bounded (1000) dedup but always
// process. A forged same-UUID envelope therefore cannot squat
// the slot and drop the real message; unverified retries are not
// recorded and [skip] lines are throttled by label with a count.
const WATCH_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function createSkipLogger(log = console.error) {
  if (typeof log !== 'function') log = console.error;
  let last = null, suppressed = 0;
  return (e) => {
    const label = require('./err-label').brokerErrLabel(e);
    if (label === last) { suppressed++; return false; }
    if (suppressed > 0)
      log(`[skip] ${last} (x${suppressed} suppressed)`);
    last = label; suppressed = 0;
    log('[skip] ' + label);
    return true;
  };
}
function createWatchGate(dedup, view, logSkip) {
  if (!dedup || typeof dedup.has !== 'function' ||
      typeof dedup.check !== 'function')
    throw new TypeError('createWatchGate dedup 畸形');
  if (typeof view !== 'function')
    throw new TypeError('createWatchGate view 必须是函数');
  const skip = typeof logSkip === 'function' ? logSkip : createSkipLogger();
  return {
    // Returns the viewed message, or null for a suppressed
    // duplicate / skipped unverified envelope.
    process(d) {
      const key = (d && typeof d.id === 'string' &&
        WATCH_UUID_RE.test(d.id)) ? d.id.toLowerCase() : null;
      if (key && dedup.has(key)) return null;
      let v;
      try { v = view(d); }
      catch (e) { skip(e); return null; }
      if (key) dedup.check(key);
      return v;
    },
  };
}

// view --listen: print each decryptable message live. Never publishes.
function watch(opts = {}) {
  requireOpts(opts, 'watch');
  if (opts.seconds !== undefined &&
      !(Number.isFinite(opts.seconds) && opts.seconds > 0))
    throw new TypeError('watch opts.seconds 必须是正有限数');
  const owner = loadOwner(opts);
  const topic = opts.topic || process.env.MB_TOPIC;
  const _te2 = require('./topic').topicError(topic); if (_te2) throw new Error(_te2);
  const mqtt = require('mqtt');
  const connOpts = {connectTimeout: 15000};
  if (process.env.HTTPS_PROXY) {
    const {HttpsProxyAgent} = require('https-proxy-agent');
    connOpts.wsOptions = {agent: new HttpsProxyAgent(process.env.HTTPS_PROXY)};
  }
  const client = mqtt.connect(require('./broker').resolveBrokerOrExit(process.env, opts.broker), connOpts);
  const gate = createWatchGate(new Dedup(), (d) => viewMessage(d, opts));
  client.on('connect', () => client.subscribe(topic, {qos: 1}));
  client.on('message', (t, m) => {
    if (m.length > 1024 * 1024) return; // inbound cap, same as daemon
    let d; try { d = JSON.parse(m.toString()); } catch (e) { return; }
    if (d.type === 'ack') return;
    const v = gate.process(d);
    if (v) console.log('[' + v.from + '] ' + v.text);
  });
  client.on('error', e => { console.error('broker 连接错误（' + require('./err-label').brokerErrLabel(e) + '，检查 MB_BROKER/代理）'); process.exit(3); });
  if (opts.seconds) setTimeout(() => { client.end(true); process.exit(0); }, opts.seconds * 1000);
  return client;
}

const USAGE = [
  'usage:',
  '  node client/owner.js join [--keys-dir DIR] [--name owner]',
  '  node client/owner.js view [--keys-dir DIR] [--name owner] [--sender NAME] < message',
  '  node client/owner.js view --listen [--seconds N]        (needs MB_TOPIC)',
  '  node client/owner.js send --allow-send --to mua,miumiu [--dry-run] < text',
  'owner is read-only by default; send requires --allow-send.',
].join('\n');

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
async function main(argv) {
  if (!Array.isArray(argv) || argv.some((a) => typeof a !== 'string'))
    throw new TypeError('main argv 必须是字符串数组');
  const [cmd, ...rest] = argv;
  // Unknown flags fail by name: a typo (--keys-dri/--allow-sned)
  // used to be silently swallowed, running with the wrong dir or
  // reporting only that --allow-send was missing.
  const flags = {}, bools = new Set(['allow-send', 'dry-run', 'listen', 'help']);
  const values = new Set(['keys-dir', 'name', 'sender', 'seconds', 'to']);
  for (let i = 0; i < rest.length; i++) {
    if (!rest[i].startsWith('--')) throw new Error('unexpected argument');
    const eq = rest[i].indexOf('=');
    const k = eq === -1 ? rest[i].slice(2) : rest[i].slice(2, eq);
    const inline = eq === -1 ? undefined : rest[i].slice(eq + 1);
    if (bools.has(k)) {
      if (inline !== undefined)
        throw new Error('--' + k + ' is a boolean flag, takes no value');
      flags[k] = true;
    } else if (values.has(k)) {
      flags[k] = inline !== undefined ? inline : rest[++i];
      if (flags[k] === undefined ||
          (inline === undefined && flags[k].startsWith('--')))
        throw new Error('--' + k + ' needs a value' +
          ' (use --' + k + '=<value> if the value starts with --)');
    } else {
      const hint = suggestFlagName(k, [...bools, ...values]);
      throw new Error('unknown flag --' + k +
        (hint ? ' (did you mean --' + hint + '?)' : ''));
    }
  }
  const opts = {keysDir: flags['keys-dir'], name: flags.name};
  if (cmd === 'join') {
    const o = joinOwner(opts);
    console.log((o.created ? 'created' : 'loaded') + ' owner identity "' + o.name + '" in ' + o.keysDir);
    console.log('share only this public-keys file with the agents: ' + o.publicKeysPath);
    console.log(JSON.stringify(o.publicKeys, null, 2));
  } else if (cmd === 'view' && flags.listen) {
    const { cliInt } = require('./env-int');
    const seconds = flags.seconds === undefined ? undefined : cliInt(flags.seconds, { min: 1, max: 86400 });
    if (seconds === null) throw new Error('--seconds must be an integer 1-86400');
    watch({ ...opts, seconds });
  } else if (cmd === 'view') {
    const v = viewMessage(fs.readFileSync(0, 'utf8'), {...opts, sender: flags.sender});
    console.log('[' + v.from + '] ' + v.text);
  } else if (cmd === 'send') {
    const envelope = sendMessage(fs.readFileSync(0, 'utf8').replace(/\n$/, ''), {
      ...opts,
      allowSend: flags['allow-send'] === true,
      recipients: flags.to ? flags.to.split(',').map(s => s.trim()).filter(Boolean) : [],
    });
    if (flags['dry-run']) console.log(JSON.stringify(envelope));
    else { await publishMessage(envelope); console.log('sent ' + envelope.id); }
  } else {
    console.error(USAGE);
    process.exit(cmd === 'help' || flags.help ? 0 : 1);
  }
}

if (require.main === module) main(process.argv.slice(2)).catch(e => { console.error(e.message); process.exit(1); });
module.exports = {joinOwner, loadOwner, loadPublicKeys, viewMessage, sendMessage, publishMessage, watch, createWatchGate, createSkipLogger};
