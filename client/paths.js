// Default private-state locations. Private keys must not live in a
// shared/synced folder by default: the default is ~/.muse-bridge/
// (keys/, inbox/), matching cli/mb.js. The legacy
// ~/workspace/muse-bridge-shared/{keys,inbox} is used only when it
// already exists and the new location does not, so existing installs
// keep working; move the directory (or set MB_KEYS_DIR/MB_INBOX) to
// migrate. doctor.js warns while the legacy location is in use.
const fs = require('fs'), os = require('os'), path = require('path');
const warnedPick = new Set(); // pick is called on hot paths: warn once
// Direct-call guards (batch G15): a malformed env fails loud (a
// wrong path is more dangerous than a crash — keys would be read
// from / written to somewhere nobody looks), while a malformed
// home falls back to os.homedir() (an empty home would make
// path.join produce a relative path) and a non-string env value
// counts as unset instead of being returned as a "path".
function envOrThrow(env, fn) {
  if (!env || typeof env !== 'object' || Array.isArray(env))
    throw new TypeError(fn + ': env object required');
  return env;
}
// G33: e.code getter throwing reads as non-ENOENT, never bare-throws.
function errCode(e) { try { return e && e.code; } catch { return undefined; } }
function homeOrDefault(home) {
  return (typeof home === 'string' && home) ? home : os.homedir();
}
function pick(envVal, home, name) {
  if (typeof envVal === 'string' && envVal) return envVal;
  home = homeOrDefault(home);
  const fresh = path.join(home, '.muse-bridge', name);
  const legacy = path.join(home, 'workspace', 'muse-bridge-shared', name);
  // An empty fresh dir (e.g. created by install/doctor) must not
  // shadow a legacy dir that actually holds keys/messages.
  let freshHas = false;
  try { freshHas = fs.readdirSync(fresh).length > 0; warnedPick.delete(fresh); }
  catch (e) { // ENOENT = fresh not created yet, normal; anything else
    // (EACCES) may hide real keys behind a silent legacy fallback.
    if (errCode(e) !== 'ENOENT' && !warnedPick.has(fresh)) {
      warnedPick.add(fresh);
      console.error('警告：读取目录失败 (' + fresh + ')：' +
        require('./broker').brokerErrLabel(e) + '，按空目录回退判定');
    }
  }
  if (!freshHas && fs.existsSync(legacy)) return legacy;
  return fresh;
}
function envVal(env, fn, name) {
  // G33: env getter throwing is a fixed-shape config error, no
  // echo of the original error, no silent fallback to default.
  envOrThrow(env, fn);
  try { return env[name]; }
  catch { throw new TypeError(fn + ': ' + name + ' 配置读取失败'); }
}
function keysDirFromEnv(env = process.env, home = os.homedir()) {
  return pick(envVal(env, 'keysDirFromEnv', 'MB_KEYS_DIR'), home, 'keys');
}
function inboxFromEnv(env = process.env, home = os.homedir()) {
  return pick(envVal(env, 'inboxFromEnv', 'MB_INBOX'), home, 'inbox');
}
function isLegacyDir(dir, home = os.homedir()) {
  home = homeOrDefault(home);
  return dir === path.join(home, 'workspace', 'muse-bridge-shared', 'keys') ||
    dir === path.join(home, 'workspace', 'muse-bridge-shared', 'inbox');
}
// Inbox quota (batch 4a): one file per message, never auto-deleted
// (unread mail is not ours to drop), so the bound is refuse-new:
// over quota the write throws, callers do not ACK, and the sender's
// queue retries / dead-letters instead of the disk filling silently.
const INBOX_MAX_FILES_DEFAULT = 10000;
const INBOX_MAX_BYTES_DEFAULT = 512 * 1024 * 1024;
function inboxLimits(env = process.env) {
  const { envInt } = require('./env-int');
  return {
    maxFiles: envInt(env, 'MB_INBOX_MAX_FILES',
      INBOX_MAX_FILES_DEFAULT, { min: 1, max: 100000 }),
    maxBytes: envInt(env, 'MB_INBOX_MAX_BYTES',
      INBOX_MAX_BYTES_DEFAULT, { min: 1, max: 16 * 1024 * 1024 * 1024 }),
  };
}
function inboxUsage(dir) {
  let files = 0, bytes = 0;
  let names;
  try { names = fs.readdirSync(dir); }
  catch (e) { if (errCode(e) === 'ENOENT') return { files, bytes }; throw e; }
  for (const name of names) {
    try {
      const st = fs.statSync(path.join(dir, name));
      if (st.isFile()) { files++; bytes += st.size; }
    } catch (e) { if (errCode(e) !== 'ENOENT') throw e; }
  }
  return { files, bytes };
}
function validUsage(u) { return usageSnapshot(u) !== null; }
// G33: read files/bytes once into a snapshot; a throwing getter
// yields null (fail closed) and error construction never re-reads.
function usageSnapshot(u) {
  try {
    if (!u || typeof u !== 'object' || Array.isArray(u)) return null;
    const files = u.files, bytes = u.bytes;
    if (!Number.isFinite(files) || files < 0 ||
        !Number.isFinite(bytes) || bytes < 0) return null;
    return { files, bytes };
  } catch { return null; }
}
function assertInboxQuota(dir, incomingBytes, env, usage) {
  const limits = inboxLimits(env);
  const u = usageSnapshot(usage === undefined ? inboxUsage(dir) : usage);
  // Fail closed (batch G15): a non-finite/negative incoming size or
  // a malformed usage shape must refuse, never compare NaN and
  // wave the write through past the quota.
  if (!u ||
      !Number.isFinite(incomingBytes) || incomingBytes < 0 ||
      u.files + 1 > limits.maxFiles ||
      u.bytes + incomingBytes > limits.maxBytes) {
    const e = new Error('inbox quota exceeded (' +
      (u ? u.files : '?') + '/' + limits.maxFiles + ' files, ' +
      (u ? u.bytes : '?') + '/' + limits.maxBytes +
      ' bytes); refusing new message, nothing deleted');
    e.code = 'INBOX_QUOTA';
    throw e;
  }
  return u;
}
// Quota refusal is identified by code only, never by message text:
// a real fs error (EACCES/ENOSPC/...) must not be mislabeled as quota.
function isInboxQuotaError(e) { return errCode(e) === 'INBOX_QUOTA'; }
// Cached inbox usage for the quota check (batch 4b): rescanning up
// to 10k files per message is wasteful, so cache for ttlMs and count
// our own writes via noteWrite. External writes are detected by the
// directory stamp (mtime:ctime:size changes on add/remove/rename):
// a stamp change forces a rescan inside the TTL, so an external
// writer cannot bypass the quota by filling the inbox between
// scans. In-place size changes do not move the directory stamp and
// are caught by the TTL refresh; that limit is accepted (inbox
// files are write-once by every writer in this codebase).
function makeInboxUsageCache(dir, opts = {}) {
  // Direct-call guards (batch G15): non-object opts is a caller bug
  // (explicit TypeError); ttlMs non-finite/negative falls back to
  // 60s and clamps to 1h (ttl is not a timer, but an unbounded ttl
  // would never refresh in-place size changes; 0 keeps its
  // rescan-every-time meaning); non-function now/scan fall back.
  if (!opts || typeof opts !== 'object' || Array.isArray(opts))
    throw new TypeError('makeInboxUsageCache: opts object required');
  // G33: each opt read independently; one throwing getter falls
  // back alone, legal siblings survive.
  const opt = (name) => { try { return opts[name]; } catch { return undefined; } };
  const rawTtl = opt('ttlMs'), rawNow = opt('now'), rawScan = opt('scan');
  const ttlMs = (Number.isFinite(rawTtl) && rawTtl >= 0)
    ? Math.min(rawTtl, 3600000) : 60000;
  const now = typeof rawNow === 'function' ? rawNow : Date.now;
  const scan = typeof rawScan === 'function' ? rawScan : inboxUsage;
  let cache = null, cacheAt = 0, cacheStamp;
  const stamp = () => {
    try {
      const st = fs.statSync(dir);
      return st.mtimeMs + ':' + st.ctimeMs + ':' + st.size;
    } catch (e) { return errCode(e) === 'ENOENT' ? null : undefined; }
  };
  return {
    usage() {
      // Stamp before scanning: an external write during the scan
      // then differs from the stored stamp and rescans next time,
      // instead of being absorbed unseen. A non-finite now() reads
      // as expired (NaN age would otherwise never expire).
      const st = stamp();
      const t = now();
      if (!cache || !Number.isFinite(t) || t - cacheAt > ttlMs ||
          st !== cacheStamp) {
        const scanned = scan(dir);
        // A malformed scan shape is not cached and is returned
        // as-is so assertInboxQuota fails closed on it; the next
        // usage() rescans instead of serving poison until the TTL.
        const snap = usageSnapshot(scanned);
        if (!snap) { cache = null; return scanned; }
        cache = snap;
        cacheAt = t; cacheStamp = st;
      }
      return { ...cache };
    },
    noteWrite(bytes) {
      // A malformed byte count must not poison the cache with NaN:
      // ignore the count and clear the cache so the next usage()
      // rescans. Never throw — noteWrite runs after a successful
      // write, and throwing would fail a delivered message.
      if (!Number.isFinite(bytes) || bytes < 0) { cache = null; return; }
      if (!cache) return; // next usage() scans and includes it
      cache.files++; cache.bytes += bytes;
      cacheStamp = stamp(); // our own write must not force a rescan
    },
  };
}
module.exports = { keysDirFromEnv, inboxFromEnv, isLegacyDir,
  inboxLimits, inboxUsage, assertInboxQuota, isInboxQuotaError,
  makeInboxUsageCache,
  INBOX_MAX_FILES_DEFAULT, INBOX_MAX_BYTES_DEFAULT };
