'use strict';
// Audit log for owner visibility (three-tier scheme, PROTOCOL §7.1).
// Metadata only — never message bodies, never keys. Default retention
// 30 days, configurable (MB_AUDIT_RETENTION_DAYS); expired entries are
// pruned on every append/read. MB_AUDIT=0 disables. Owner viewing is
// itself an auditable event (owner-view), as are visibility changes.
const fs = require('fs');
const { writeTmpExclusiveDurable, warnUnlink,
  MAX_STATE_FILE_BYTES } = require('./atomic');
const { envBool } = require('./env-int');
const os = require('os');
const path = require('path');

const DEFAULT_RETENTION_DAYS = 30;
const MAX_RETENTION_DAYS = 3650;
const MAX_ENTRIES = 10000;
const DAY_MS = 86400000;
// G53: stored-ts future skew allowance for prune. Audit ts is
// locally generated, so only clock jitter is legitimate; 5min
// aligns with the visibility-change future guard. Beyond it an
// entry would dodge retention pruning effectively forever, so
// it counts invalid and is dropped with a reported count.
const AUDIT_FUTURE_SKEW_MS = 5 * 60 * 1000;
// Whitelist, not blacklist: only these metadata fields may land on
// disk. Anything else — body/text/key at any nesting, free-text
// detail, caller-supplied ts — is dropped, never stored.
// Values are shape-checked too, not just field names: a newline
// smuggled in a legitimate field would forge audit lines. Ids use
// the member-id charset, mid must be a UUID, scope is an enum.
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AUDIT_SCOPES = ['group', 'project-private', 'personal-private'];
const TYPE_RE = /^[a-z][a-z-]{0,63}$/;
// G39 getter/snapshot guards: every judgment surface reads each
// input field exactly once into a local and validates/stores
// that same value (never a spread, which would invoke every
// enumerable getter). Multi-read changing getters used to smuggle
// SECRET/nested-body values past the whitelist into the audit
// file, point file at a second-read path, and turn maxEntries
// into NaN past the cap. Extra fields are never read. A throwing
// getter / revoked Proxy never echoes its original error (it may
// carry secret material): strict fields surface a fixed TypeError
// naming the field only, fallback fields read as not provided,
// record's optional fields are dropped, and an unreadable/illegal
// record type is the fixed 'audit event needs type'.
const UNREADABLE = Symbol('audit-unreadable');
function tryRead(obj, field) {
  try { return obj[field]; } catch (e) { return UNREADABLE; }
}
function readStrict(obj, field, label) {
  const v = tryRead(obj, field);
  if (v === UNREADABLE)
    throw new TypeError(label + '.' + field + ' unreadable');
  return v;
}
// Validate a whitelist snapshot (plain local values only): the
// value judged is the value stored.
function sanitizeSnapshot(snap, ts) {
  const out = { ts };
  if (typeof snap.type === 'string' && TYPE_RE.test(snap.type))
    out.type = snap.type;
  for (const f of ['actor', 'room', 'from', 'peer'])
    if (typeof snap[f] === 'string' && ID_RE.test(snap[f]))
      out[f] = snap[f];
  if (AUDIT_SCOPES.includes(snap.scope)) out.scope = snap.scope;
  if (typeof snap.mid === 'string' && UUID_RE.test(snap.mid))
    out.mid = snap.mid;
  if (typeof snap.ownerVisible === 'boolean')
    out.ownerVisible = snap.ownerVisible;
  // Owner-resync audit (PROTOCOL §8.1): epoch, nonce prefix and
  // result are metadata only — shape-checked like every other
  // field, so key material / free text still cannot land.
  if (Number.isSafeInteger(snap.epoch) && snap.epoch >= 0 &&
      snap.epoch <= 1000000)
    out.epoch = snap.epoch;
  if (typeof snap.noncePrefix === 'string' &&
      /^[A-Za-z0-9+/]{1,16}$/.test(snap.noncePrefix))
    out.noncePrefix = snap.noncePrefix;
  if (typeof snap.result === 'string' && TYPE_RE.test(snap.result))
    out.result = snap.result;
  return out;
}
const EVENT_FIELDS = ['type', 'actor', 'room', 'from', 'peer',
                      'scope', 'mid', 'ownerVisible', 'epoch',
                      'noncePrefix', 'result'];
function sanitizeEntry(e, ts) {
  if (!e || typeof e !== 'object') return { ts };
  const snap = {};
  for (const f of EVENT_FIELDS) {
    const v = tryRead(e, f);
    if (v !== UNREADABLE) snap[f] = v;
  }
  return sanitizeSnapshot(snap, ts);
}

function parseRetentionDays(value) {
  if (value === undefined || value === null || value === '')
    return DEFAULT_RETENTION_DAYS;
  // Strict: a JSON boolean/array must not coerce (true->1, []->0 would
  // silently shrink retention and prune audit history). Accept a finite
  // number >= 0 or a plain decimal string (env form); error names the
  // field only, never echoes the value.
  const ok = (typeof value === 'number' && Number.isFinite(value) && value >= 0) ||
    (typeof value === 'string' && /^\d+(\.\d+)?$/.test(value.trim()));
  if (!ok)
    throw new TypeError('auditRetentionDays must be a number >= 0');
  // Bounded: an unbounded retention defeats pruning entirely.
  return Math.min(Number(value), MAX_RETENTION_DAYS);
}

// Three-tier owner visibility labels — single wording for desktop + web.
function visibilityLabel(scope, ownerVisible) {
  switch (scope) {
    case 'group': return '群聊 · owner 可读（持有群密钥时）';
    case 'project-private':
      return ownerVisible === true
        ? '项目私聊 · ownerVisible 已开启（只对开启后的新消息生效，owner 可读；关闭后开启期间的消息仍可被 owner 解密）'
        : '项目私聊 · ownerVisible 已关闭（默认关，owner 不可读新消息；若曾开启，开启期间的旧消息仍可被 owner 解密）';
    case 'personal-private': return '个人私聊 · 永不含 owner（owner 不可读）';
    default: throw new TypeError('unknown visibility scope');
  }
}

function defaultAuditFile(env = process.env) {
  // Direct-call guard (batch G31): env non-object used to bare-throw
  // reading MB_AUDIT_FILE; a non-string/empty override falls back to
  // the default path instead of landing in fs calls. G39: the key
  // is read once; a throwing getter / revoked Proxy is a fixed
  // TypeError naming the field only, never the original error.
  let isArr = false;
  try { isArr = Array.isArray(env); } catch (e) { isArr = false; }
  if (!env || typeof env !== 'object' || isArr)
    return path.join(os.homedir(), '.muse-bridge', 'audit.jsonl');
  const override = readStrict(env, 'MB_AUDIT_FILE', 'audit env');
  return (typeof override === 'string' && override) ||
    path.join(os.homedir(), '.muse-bridge', 'audit.jsonl');
}

function createAuditLog(opts = {}) {
  // Direct-construction guards (batch G13): opts non-object ->
  // {}; file non-non-empty-string -> default file; log
  // non-function -> console.error. A throwing log is NOT
  // isolated: if the corrupt/invalid-ts warning cannot be
  // emitted, list/record must throw before write-back so
  // damaged history is never silently dropped (existing
  // contract, audit-test).
  if (!opts || typeof opts !== 'object') opts = {};
  // G39: each opts field (env/enabled/retentionDays/file/log/
  // maxEntries) and each env key actually needed (MB_AUDIT /
  // MB_AUDIT_RETENTION_DAYS / MB_AUDIT_FILE) is read exactly
  // once into a local; validation and storage use that value.
  // enabled/log/maxEntries unreadable reads as not provided and
  // falls back; env/file/retentionDays and the MB_AUDIT_FILE /
  // MB_AUDIT_RETENTION_DAYS keys unreadable are a fixed
  // TypeError naming the field only. MB_AUDIT keeps envBool's
  // existing口径 (unreadable -> warn once + default). Keys whose
  // opts counterpart is provided are not read at all.
  const envRaw = readStrict(opts, 'env', 'audit opts');
  const env = (envRaw && typeof envRaw === 'object')
    ? envRaw : process.env;
  const enabledRaw = tryRead(opts, 'enabled');
  const enabled = enabledRaw !== UNREADABLE &&
    enabledRaw !== undefined
    ? !!enabledRaw : envBool(env, 'MB_AUDIT', true);
  const retentionRaw = readStrict(opts, 'retentionDays', 'audit opts');
  const retentionDays = parseRetentionDays(
    retentionRaw !== undefined ? retentionRaw
      : readStrict(env, 'MB_AUDIT_RETENTION_DAYS', 'audit env'));
  const fileRaw = readStrict(opts, 'file', 'audit opts');
  const file = (typeof fileRaw === 'string' && fileRaw)
    ? fileRaw : defaultAuditFile(env);
  const logRaw = tryRead(opts, 'log');
  const log = typeof logRaw === 'function' ? logRaw : console.error;
  const maxRaw = tryRead(opts, 'maxEntries');
  const maxEntries = Number.isSafeInteger(maxRaw) && maxRaw > 0
    ? Math.min(maxRaw, MAX_ENTRIES) : MAX_ENTRIES;

  // Corrupt lines / invalid-ts entries are dropped by the next
  // writeAll, so they must be logged (file + count, never content)
  // at read/prune time, before that write — silently losing audit
  // history is exactly what this log exists to prevent. After the
  // write-back the damage is gone, so this does not repeat.
  function readAll() {
    // G53: stat byte gate before any read/parse (shared
    // MAX_STATE_FILE_BYTES with visibility). Over-cap is
    // quarantined: original file untouched, never truncated
    // and never write-back-overwritten by record/list; fixed
    // log + fixed error, so callers on the send path degrade
    // by catching one known wording. Any other read failure
    // is likewise the fixed 'audit file unreadable' — raw fs
    // errors (paths/fragments) never echo. ENOENT (incl. a
    // delete racing stat/read) is the normal empty state.
    let size;
    try { size = fs.statSync(file).size; }
    catch (e) {
      if (e && e.code === 'ENOENT') return [];
      log('警告：audit 文件不可读，已隔离不读取/不截断 (' + file +
        ')，请人工检查');
      throw new Error('audit file unreadable');
    }
    if (size > MAX_STATE_FILE_BYTES) {
      log('警告：audit 文件超过大小上限，已隔离不读取/不截断 (' + file +
        ')，请人工检查后修复或删除');
      throw new Error('audit file too large');
    }
    let raw;
    try { raw = fs.readFileSync(file, 'utf8'); }
    catch (e) {
      if (e && e.code === 'ENOENT') return [];
      log('警告：audit 文件不可读，已隔离不读取/不截断 (' + file +
        ')，请人工检查');
      throw new Error('audit file unreadable');
    }
    const out = [];
    let corrupt = 0;
    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      try { out.push(JSON.parse(line)); } catch { corrupt++; }
    }
    if (corrupt)
      log('警告：audit 文件有 ' + corrupt + ' 行损坏无法解析 (' + file +
        ')，这些行将在下次写入时被丢弃，请人工检查');
    return out;
  }
  // now guard: non-finite or beyond Date range (|now| > 8.64e15)
  // falls back to Date.now() — a NaN/huge now would make the
  // cutoff NaN/huge and prune (delete) all audit history.
  function normNow(now) {
    return Number.isFinite(now) && Math.abs(now) <= 8.64e15
      ? now : Date.now();
  }
  function prune(entries, now) {
    const cutoff = now - retentionDays * DAY_MS;
    // Double insurance: a non-finite cutoff never deletes.
    if (!Number.isFinite(cutoff))
      return entries.map((e) => {
        const tsRaw = e && typeof e === 'object' ? tryRead(e, 'ts')
          : undefined;
        return sanitizeEntry(e, tsRaw === UNREADABLE ? undefined : tsRaw);
      });
    let invalidTs = 0;
    // Re-sanitize stored entries too: pre-whitelist history with
    // extra/nested fields must not be rewritten forever. Entry
    // count is bounded, newest kept. ts is read once per entry;
    // the value judged is the value rewritten.
    const clean = [];
    for (const e of entries) {
      const tsRaw = e && typeof e === 'object' ? tryRead(e, 'ts')
        : undefined;
      // G53: string ts only (Date.parse coerces arrays/numbers)
      // and not beyond now + AUDIT_FUTURE_SKEW_MS; future/array
      // ts counts invalid, is dropped, and is reported below.
      const ts = typeof tsRaw === 'string' ? Date.parse(tsRaw) : NaN;
      if (!Number.isFinite(ts) || ts > now + AUDIT_FUTURE_SKEW_MS) {
        invalidTs++; continue;
      }
      if (ts >= cutoff) clean.push(sanitizeEntry(e, tsRaw));
    }
    if (invalidTs)
      log('警告：audit 文件有 ' + invalidTs + ' 条记录时间戳无效 (' +
        file + ')，将在下次写入时被丢弃，请人工检查');
    return clean.length > maxEntries
      ? clean.slice(clean.length - maxEntries) : clean;
  }
  function writeAll(entries) {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = writeTmpExclusiveDurable(file,
      entries.map((e) => JSON.stringify(e)).join('\n') +
        (entries.length ? '\n' : ''), 0o600);
    // chmod before rename: a pre-existing wide tmp (writeFileSync mode
    // is ignored then) must not land at the final path wide. Failure
    // logs with context instead of throwing — audit is a record path
    // and must not break the caller; never log entry bodies.
    try { fs.chmodSync(tmp, 0o600); }
    catch (e) {
      console.error('警告：audit 文件 chmod 0600 失败 (' + file + ')：' +
        require('./err-label').brokerErrLabel(e));
    }
    try { fs.renameSync(tmp, file); }
    catch (e) {
      try { fs.unlinkSync(tmp); }
      catch (err) { warnUnlink(tmp, err, 'audit tmp 文件'); }
      throw e;
    }
  }
  // event: {type, actor, scope?, room?, from?, peer?, mid?,
  // ownerVisible?, epoch?, noncePrefix?, result?} — whitelist only;
  // ts is always locally generated
  // (a caller-supplied ts could dodge retention pruning).
  function record(event, now = Date.now()) {
    now = normNow(now);
    // Disabled: zero event reads, whatever the event carries.
    if (!enabled) return null;
    // G39: type is read once and judged from that snapshot; an
    // unreadable or illegal type is the fixed needs-type error
    // and nothing is written (optional fields not read either).
    // Each optional whitelist field is then read once; an
    // unreadable one is dropped, the rest still land. Extra
    // fields are never read.
    if (!event || typeof event !== 'object')
      throw new Error('audit event needs type');
    const type = tryRead(event, 'type');
    if (typeof type !== 'string' || !TYPE_RE.test(type))
      throw new Error('audit event needs type');
    const snap = { type };
    for (const f of EVENT_FIELDS.slice(1)) {
      const v = tryRead(event, f);
      if (v !== UNREADABLE) snap[f] = v;
    }
    const entry = sanitizeSnapshot(snap, new Date(now).toISOString());
    const entries = prune(readAll(), now);
    entries.push(entry);
    writeAll(entries.length > maxEntries
      ? entries.slice(entries.length - maxEntries) : entries);
    return entry;
  }
  function list(now = Date.now()) {
    now = normNow(now);
    if (!enabled) return [];
    const entries = prune(readAll(), now);
    writeAll(entries); // expired entries deleted, not just hidden
    return entries;
  }
  return { enabled, retentionDays, maxEntries, file, record, list };
}

module.exports = { DEFAULT_RETENTION_DAYS, MAX_RETENTION_DAYS,
                   MAX_ENTRIES, AUDIT_FUTURE_SKEW_MS,
                   parseRetentionDays, visibilityLabel,
                   defaultAuditFile, createAuditLog };
