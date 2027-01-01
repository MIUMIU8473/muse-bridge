'use strict';
// Exclusive tmp creation for atomic state writes. A random suffix
// lowers predictability but is not an exclusivity guarantee: 'wx'
// refuses any existing tmp outright instead of following a
// pre-planted symlink or racing another writer onto the same name.
// On EEXIST retry with a fresh random name (bounded); other errors
// propagate to the caller, which owns the chmod/rename口径
// (log-and-land vs throw-and-keep-old differs per state file).
const crypto = require('crypto'), fs = require('fs');
const path = require('path');

// G53: single-source byte cap for whole-file state reads
// (visibility state, audit log). Callers stat before reading /
// parsing; an over-cap file is quarantined untouched (never
// truncated, never silently dropped), aligned with the 16MiB
// join/dedup persisted-file caps.
const MAX_STATE_FILE_BYTES = 16 * 1024 * 1024;

// Cleanup unlink that fails leaves a tmp/partial behind (possibly
// key material); ENOENT means already gone, anything else warns
// with path + error code only, never contents. Callers keep their
// own throw / best-effort semantics.
function warnUnlink(file, err, label = '文件', log = console.error) {
  if (typeof log !== 'function') log = console.error;
  // G33: a throwing err.code getter reads as non-ENOENT (warn
  // unknown), and Symbol / throwing-toString label/file fall back
  // to fixed placeholders — cleanup warning must never mask the
  // original error the caller is about to rethrow.
  let code;
  try { code = err && err.code; } catch { code = undefined; }
  if (err && code !== 'ENOENT') {
    const safe = (v, fb) => {
      try { return typeof v === 'string' && v ? v : fb; }
      catch { return fb; }
    };
    try {
      log('警告：' + safe(label, '文件') + ' unlink 失败 (' +
        safe(file, '<path>') + ')：' +
        require('./err-label').brokerErrLabel(err));
    } catch {}
  }
}

// Direct-call guards (G25): a malformed file/data/mode fails loudly
// here instead of being coerced into a junk tmp name on disk, and
// attempts can never make the retry loop run zero times and throw
// an unassigned lastErr (undefined).
function guardFile(file) {
  if (typeof file !== 'string' || file === '')
    throw new TypeError('atomic: file must be a non-empty string');
}
function guardData(data) {
  if (typeof data !== 'string' && !Buffer.isBuffer(data) &&
      !(data instanceof Uint8Array))
    throw new TypeError('atomic: data must be string|Buffer|Uint8Array');
}
function guardMode(mode) {
  if (!Number.isInteger(mode) || mode < 0 || mode > 0o777)
    throw new TypeError('atomic: mode must be an integer in 0..0o777');
}
function guardAttempts(attempts) {
  if (!Number.isInteger(attempts) || attempts < 1) return 3;
  return Math.min(attempts, 10);
}

function tmpName(file) {
  return file + '.tmp-' + process.pid + '-' +
    crypto.randomBytes(6).toString('hex');
}

// G46: failure cleanup unlinks only the file this fd created.
// Capture dev+ino from the fd at creation; before unlink, lstat
// the path and require the same dev+ino, so a path replaced
// mid-write (rename over / symlink swap) is never deleted, while
// our own partial tmp (possibly key material) is always removed.
function fdIdentity(fd) {
  try { const st = fs.fstatSync(fd); return { dev: st.dev, ino: st.ino }; }
  catch { return null; }
}
function unlinkIfSame(file, id, label) {
  if (!id) return; // cannot prove ownership: never delete blind
  let st;
  try { st = fs.lstatSync(file); }
  catch (e) { warnUnlink(file, e, label); return; }
  if (st.dev !== id.dev || st.ino !== id.ino) return; // replaced: keep
  try { fs.unlinkSync(file); }
  catch (e) { warnUnlink(file, e, label); }
}

// Write data to a fresh exclusive tmp next to file; returns tmp path.
function writeTmpExclusive(file, data, mode = 0o600, attempts = 3) {
  guardFile(file); guardData(data); guardMode(mode);
  const { tmp, fd } = openTmpExclusive(file, mode, attempts);
  const id = fdIdentity(fd);
  try {
    fs.writeFileSync(fd, data);
  } catch (e) {
    try { fs.closeSync(fd); } catch {}
    unlinkIfSame(tmp, id, 'tmp 文件');
    throw e;
  }
  // G60⑤: non-durable has no fsync proof the bytes landed; a
  // close failure (ENOSPC on flush) must not let a partial tmp
  // be renamed into place. Clean up our own tmp and rethrow the
  // original error; exactly one close attempt. The durable
  // variants keep swallowing close after fsync (contents are
  // already proven complete there).
  try { fs.closeSync(fd); }
  catch (e) { unlinkIfSame(tmp, id, 'tmp 文件'); throw e; }
  return tmp;
}

// Open a fresh exclusive tmp fd (caller writes/fsyncs/closes).
function openTmpExclusive(file, mode = 0o600, attempts = 3) {
  guardFile(file); guardMode(mode);
  attempts = guardAttempts(attempts);
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    const tmp = tmpName(file);
    try {
      return { tmp, fd: fs.openSync(tmp, 'wx', mode) };
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      lastErr = e;
    }
  }
  throw lastErr;
}

// Durable variant for sensitive files (private keys, group ring):
// exclusive tmp, write, fsync the tmp file before the caller renames
// it into place, so a crash cannot land a torn/empty key file. Any
// failure after creation removes the tmp (it may hold key material)
// and rethrows; the caller's old file is never touched here.
// Directory fsync is deliberately not done: it is not portable
// (Windows cannot fsync a directory handle), so durability covers
// file contents, not the rename's directory entry.
function writeTmpExclusiveDurable(file, data, mode = 0o600, attempts = 3) {
  guardFile(file); guardData(data); guardMode(mode);
  const { tmp, fd } = openTmpExclusive(file, mode, attempts);
  const id = fdIdentity(fd);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } catch (e) {
    try { fs.closeSync(fd); } catch {}
    unlinkIfSame(tmp, id, 'tmp 文件');
    throw e;
  }
  // Contents are complete and fsynced: a close failure here must
  // not delete the finished file or trigger a second close.
  try { fs.closeSync(fd); } catch {}
  return tmp;
}

// Durable exclusive write at the final path (inbox delivery): 'wx'
// refuses an existing file, contents are fsynced before return so a
// caller that ACKs after this returns cannot lose the message to a
// crash between ACK and flush. Failure after creation removes the
// partial file and rethrows (no ACK, sender retries); an EEXIST
// leaves the existing file untouched.
function writeExclusiveDurable(file, data, mode = 0o600) {
  guardFile(file); guardData(data); guardMode(mode);
  const fd = fs.openSync(file, 'wx', mode);
  const id = fdIdentity(fd);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } catch (e) {
    try { fs.closeSync(fd); } catch {}
    unlinkIfSame(file, id, 'partial 文件');
    throw e;
  }
  // Complete + fsynced: close failure keeps the file (caller may
  // ACK), and there is no second close.
  try { fs.closeSync(fd); } catch {}
  return file;
}

// Sweep crash-leftover atomic tmp files in dir (supervisor startup).
// Only strict own-shape names (<file>.tmp-<pid>-<12hex>) are ever
// candidates; anything else is untouched. A candidate is removed
// only when it is a regular file (lstat: symlinks never followed
// or deleted), not this process's own pid, and either older than
// maxAgeMs (default 1h) or its pid is no longer alive. Best-effort:
// never throws, counts only — names/contents are never logged
// (a tmp may hold key material). opts.now / opts.isAlive injectable
// for tests.
const STALE_TMP_RE = /\.tmp-(\d+)-[0-9a-f]{12}$/;
function pidAlive(pid) {
  try { process.kill(pid, 0); return true; }
  catch (e) { return !!(e && e.code === 'EPERM'); }
}
function sweepStaleTmp(dir, opts = {}) {
  const out = { scanned: 0, removed: 0, kept: 0, errors: 0 };
  if (typeof dir !== 'string' || dir === '') return out;
  const o = opts && typeof opts === 'object' ? opts : {};
  const now = Number.isFinite(o.now) ? o.now : Date.now();
  const maxAgeMs = Number.isFinite(o.maxAgeMs) && o.maxAgeMs >= 0
    ? o.maxAgeMs : 60 * 60 * 1000;
  const isAlive = typeof o.isAlive === 'function' ? o.isAlive : pidAlive;
  let names;
  try { names = fs.readdirSync(dir); } catch { return out; }
  for (const name of names) {
    const m = STALE_TMP_RE.exec(name);
    if (!m) continue;
    out.scanned++;
    const pid = Number(m[1]);
    if (pid === process.pid) { out.kept++; continue; }
    const full = path.join(dir, name);
    let st;
    try { st = fs.lstatSync(full); }
    catch (e) { if (e && e.code === 'ENOENT') out.kept++; else out.errors++; continue; }
    if (!st.isFile()) { out.kept++; continue; } // symlink/dir: never touch
    let alive;
    try { alive = !!isAlive(pid); } catch { alive = true; }
    if (alive && now - st.mtimeMs <= maxAgeMs) { out.kept++; continue; }
    // Re-verify identity right before unlink (replaced path kept).
    try {
      const st2 = fs.lstatSync(full);
      if (!st2.isFile() || st2.dev !== st.dev || st2.ino !== st.ino) {
        out.kept++; continue;
      }
      fs.unlinkSync(full);
      out.removed++;
    } catch (e) {
      if (e && e.code === 'ENOENT') out.kept++; else out.errors++;
    }
  }
  return out;
}


// Sweep several known state dirs (whitelist, non-recursive): the
// top state dir plus subdirs like keys/ where ring/pub atomic tmp
// land. Same guards per dir; counts aggregated, never names.
function sweepStaleTmpDirs(dirs, opts = {}) {
  const out = { scanned: 0, removed: 0, kept: 0, errors: 0 };
  if (!Array.isArray(dirs)) return out;
  for (const dir of dirs) {
    const r = sweepStaleTmp(dir, opts);
    out.scanned += r.scanned; out.removed += r.removed;
    out.kept += r.kept; out.errors += r.errors;
  }
  return out;
}

module.exports = {
  MAX_STATE_FILE_BYTES,
  writeTmpExclusive, openTmpExclusive, writeTmpExclusiveDurable,
  writeExclusiveDurable, warnUnlink, sweepStaleTmp, sweepStaleTmpDirs,
};
