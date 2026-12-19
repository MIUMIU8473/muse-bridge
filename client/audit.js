'use strict';
// Audit log for owner visibility (three-tier scheme, PROTOCOL §7.1).
// Metadata only — never message bodies, never keys. Default retention
// 30 days, configurable (MB_AUDIT_RETENTION_DAYS); expired entries are
// pruned on every append/read. MB_AUDIT=0 disables. Owner viewing is
// itself an auditable event (owner-view), as are visibility changes.
const fs = require('fs');
const { writeTmpExclusiveDurable, warnUnlink } = require('./atomic');
const { envBool } = require('./env-int');
const os = require('os');
const path = require('path');

const DEFAULT_RETENTION_DAYS = 30;
const DAY_MS = 86400000;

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
    throw new Error('auditRetentionDays must be a number >= 0');
  return Number(value);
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
    default: throw new Error('unknown visibility scope');
  }
}

function defaultAuditFile(env = process.env) {
  return env.MB_AUDIT_FILE ||
    path.join(os.homedir(), '.muse-bridge', 'audit.jsonl');
}

function createAuditLog(opts = {}) {
  const env = opts.env || process.env;
  const enabled = opts.enabled !== undefined ? !!opts.enabled
    : envBool(env, 'MB_AUDIT', true);
  const retentionDays = parseRetentionDays(
    opts.retentionDays !== undefined ? opts.retentionDays
      : env.MB_AUDIT_RETENTION_DAYS);
  const file = opts.file || defaultAuditFile(env);
  const log = opts.log || console.error;

  // Corrupt lines / invalid-ts entries are dropped by the next
  // writeAll, so they must be logged (file + count, never content)
  // at read/prune time, before that write — silently losing audit
  // history is exactly what this log exists to prevent. After the
  // write-back the damage is gone, so this does not repeat.
  function readAll() {
    let raw;
    try { raw = fs.readFileSync(file, 'utf8'); }
    catch (e) { if (e.code === 'ENOENT') return []; throw e; }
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
  function prune(entries, now) {
    const cutoff = now - retentionDays * DAY_MS;
    let invalidTs = 0;
    const kept = entries.filter((e) => {
      const ts = Date.parse(e && e.ts);
      if (!Number.isFinite(ts)) { invalidTs++; return false; }
      return ts >= cutoff;
    });
    if (invalidTs)
      log('警告：audit 文件有 ' + invalidTs + ' 条记录时间戳无效 (' +
        file + ')，将在下次写入时被丢弃，请人工检查');
    return kept;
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
        require('./broker').brokerErrLabel(e));
    }
    try { fs.renameSync(tmp, file); }
    catch (e) {
      try { fs.unlinkSync(tmp); }
      catch (err) { warnUnlink(tmp, err, 'audit tmp 文件'); }
      throw e;
    }
  }
  // event: {type, actor, scope?, room?, mid?, detail?} — body/keys stripped.
  function record(event, now = Date.now()) {
    if (!enabled) return null;
    if (!event || !event.type) throw new Error('audit event needs type');
    const { body, text, key, privateKey, ...meta } = event;
    const entry = { ts: new Date(now).toISOString(), ...meta };
    const entries = prune(readAll(), now);
    entries.push(entry);
    writeAll(entries);
    return entry;
  }
  function list(now = Date.now()) {
    if (!enabled) return [];
    const entries = prune(readAll(), now);
    writeAll(entries); // expired entries deleted, not just hidden
    return entries;
  }
  return { enabled, retentionDays, file, record, list };
}

module.exports = { DEFAULT_RETENTION_DAYS, parseRetentionDays,
                   visibilityLabel, defaultAuditFile, createAuditLog };
