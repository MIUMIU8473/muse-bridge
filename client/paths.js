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
  // G48③: an empty homedir fails loud instead of yielding a
  // relative path that drops private keys in the cwd.
  const h = (typeof home === 'string' && home) ? home : os.homedir();
  if (typeof h !== 'string' || !h)
    throw new Error('paths: homedir unavailable');
  return path.resolve(h);
}
const warnedSymlink = new Set();
function checkDir(dir) {
  // G48③: lstat fresh/legacy; a non-directory fails loud, a
  // symlink warns once but stays compatible with existing installs
  // (legacy migration must not be killed), non-ENOENT never swallowed.
  let st;
  try { st = fs.lstatSync(dir); }
  catch (e) { if (errCode(e) === 'ENOENT') return false; throw e; }
  if (st.isSymbolicLink()) {
    if (!warnedSymlink.has(dir)) {
      warnedSymlink.add(dir);
      console.error('警告：目录是符号链接 (' + dir + ')，兼容存量继续使用');
    }
    const followed = fs.statSync(dir); // broken link throws, not swallowed
    if (!followed.isDirectory())
      throw new Error('paths: not a directory: ' + dir);
    return true;
  }
  if (!st.isDirectory()) throw new Error('paths: not a directory: ' + dir);
  return true;
}
// G60②: a fresh dir holding only crash-leftover atomic tmp files
// must not shadow legacy keys. Bounded scan (64 entries, fixed):
// skip only strict atomic tmp names (<file>.tmp-<pid>-<12hex>);
// all-tmp within the bound falls back to legacy, a full 64 of tmp
// reads conservatively as freshHas (more may follow), tmp files
// are never deleted here.
const FRESH_SCAN_CAP = 64;
const ATOMIC_TMP_RE = /\.tmp-\d+-[0-9a-f]{12}$/;
function pick(envVal, home, name) {
  // G48③: pin env paths absolute (resolve keeps a relative value
  // pointing where it pointed, just no longer cwd-dependent later).
  // G60③: blank (all-whitespace) env counts as unset; a non-empty
  // value is resolved untrimmed (spaces are part of the path the
  // operator wrote) and must pass checkDir — nonexistent is
  // allowed (created later), a file fails loud, symlink warns.
  if (typeof envVal === 'string' && envVal.trim() !== '') {
    const resolved = path.resolve(envVal);
    // ENOTDIR (an ancestor is currently a file) reads as
    // not-yet-existing, like ENOENT: the daemon must still start
    // and fail per-write until the operator fixes the ancestor
    // (daemon-test ENOTDIR recovery), not die at config time.
    // Only the path itself being a file fails loud here.
    try { checkDir(resolved); }
    catch (e) { if (errCode(e) !== 'ENOTDIR') throw e; }
    return resolved;
  }
  home = homeOrDefault(home);
  const fresh = path.join(home, '.muse-bridge', name);
  const legacy = path.join(home, 'workspace', 'muse-bridge-shared', name);
  // An empty fresh dir (e.g. created by install/doctor) must not
  // shadow a legacy dir that actually holds keys/messages.
  let freshHas = false;
  if (checkDir(fresh)) {
    const dh = fs.opendirSync(fresh);
    try {
      let scanned = 0, ent;
      while ((ent = dh.readSync()) !== null) {
        if (!ATOMIC_TMP_RE.test(ent.name)) { freshHas = true; break; }
        if (++scanned >= FRESH_SCAN_CAP) { freshHas = true; break; }
      }
    } finally { dh.closeSync(); }
  }
  if (!freshHas && checkDir(legacy)) return legacy;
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
  if (typeof dir !== 'string' || !dir) return false;
  const resolved = path.resolve(dir);
  const legacy = ['keys', 'inbox'].map((n) =>
    path.join(home, 'workspace', 'muse-bridge-shared', n));
  if (legacy.includes(resolved)) return true;
  // G60③: a symlinked spelling of the legacy dir is still legacy
  // (doctor's shared-folder warning must not be dodged by a link).
  // realpath both sides; either side missing falls back to the
  // string comparison above.
  let real;
  try { real = fs.realpathSync(resolved); } catch { return false; }
  return legacy.some((l) => {
    try { return fs.realpathSync(l) === real; } catch { return false; }
  });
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
function inboxUsage(dir, limits) {
  // G48⑤: lstat (symlinks counted as themselves, never followed),
  // subdirectories recursed into the quota, and a hard scan cap
  // with early stop: overflow is reported saturated, never as an
  // underestimated count that waves writes past the quota.
  const lim = limits && Number.isFinite(limits.maxFiles) &&
      Number.isFinite(limits.maxBytes) ? limits : inboxLimits();
  let files = 0, bytes = 0, scanned = 0;
  const stack = [dir];
  let root = true;
  while (stack.length) {
    const cur = stack.pop();
    let dh;
    try { dh = fs.opendirSync(cur); }
    catch (e) {
      if (errCode(e) === 'ENOENT') { if (root) return { files, bytes }; continue; }
      throw e;
    }
    root = false;
    try {
      let ent;
      while ((ent = dh.readSync()) !== null) {
        if (++scanned > lim.maxFiles)
          return { files, bytes, overflow: true };
        const full = path.join(cur, ent.name);
        let st;
        try { st = fs.lstatSync(full); }
        catch (e) { if (errCode(e) === 'ENOENT') continue; throw e; }
        if (st.isDirectory()) { stack.push(full); continue; }
        files++; bytes += st.size;
        if (files > lim.maxFiles || bytes > lim.maxBytes)
          return { files, bytes, overflow: true };
      }
    } finally { dh.closeSync(); }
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
    const snap = { files, bytes };
    if (u.overflow === true) snap.overflow = true;
    return snap;
  } catch { return null; }
}
function assertInboxQuota(dir, incomingBytes, env, usage) {
  const limits = inboxLimits(env);
  const u = usageSnapshot(usage === undefined ? inboxUsage(dir, limits) : usage);
  // Fail closed (batch G15): a non-finite/negative incoming size or
  // a malformed usage shape must refuse, never compare NaN and
  // wave the write through past the quota.
  if (!u || u.overflow === true ||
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
    // G60①: capture immediately before the write and hand the
    // value to noteWrite as proof no external write landed since
    // the cached stamp.
    stamp,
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
    noteWrite(bytes, stampBefore) {
      // A malformed byte count must not poison the cache with NaN:
      // ignore the count and clear the cache so the next usage()
      // rescans. Never throw — noteWrite runs after a successful
      // write, and throwing would fail a delivered message.
      if (!Number.isFinite(bytes) || bytes < 0) { cache = null; return; }
      if (!cache) return; // next usage() scans and includes it
      // G60①: restamp only on proof — stampBefore captured tight
      // before the write and equal to the cached stamp means no
      // external write landed in between, so the increment is the
      // whole change. Missing/mismatched proof invalidates instead
      // of incrementing: unconditional restamp absorbed external
      // writes into the cache and let the quota be bypassed.
      // Residual race: an external write between the stampBefore
      // capture and our write is still absorbed; tight capture
      // keeps that window minimal and the TTL rescan bounds it.
      if (stampBefore === undefined || stampBefore !== cacheStamp) {
        cache = null; return;
      }
      cache.files++; cache.bytes += bytes;
      cacheStamp = stamp(); // our own write must not force a rescan
    },
  };
}
module.exports = { keysDirFromEnv, inboxFromEnv, isLegacyDir,
  inboxLimits, inboxUsage, assertInboxQuota, isInboxQuotaError,
  makeInboxUsageCache,
  INBOX_MAX_FILES_DEFAULT, INBOX_MAX_BYTES_DEFAULT };
