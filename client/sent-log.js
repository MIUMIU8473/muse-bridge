// muse-bridge sent metadata log (ack semantics batch): one JSON line
// per send outcome in sent.jsonl next to the other bridge state
// (queue/dedup), so a sender-side mid can be reconciled against the
// receiver's inbox log line (mid + filename) after the fact.
// Metadata only, by whitelist: {ts, mid, to, ackedBy, kind, status,
// ms}. The message body, ciphertext and key material can never land
// here even if a caller passes them -- unknown fields are dropped.
// Env: MB_SENT_LOG=0 disables, MB_SENT_LOG_FILE overrides the path.
const fs = require('fs');
const path = require('path');
const { envBool } = require('./env-int');

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const safeRead = (o, k) => {
  try { return { ok: true, value: o[k] }; }
  catch { return { ok: false, value: undefined }; }
};
// Bounded, control-char-free metadata string or null. Names/ids only;
// anything else (a pasted secret with newlines, a huge blob) is
// dropped rather than echoed into the log.
function metaStr(v, max = 512) {
  return typeof v === 'string' && v && v.length <= max &&
    !/[\u0000-\u001f\u007f]/.test(v) ? v : null;
}

function sentLogFileFromEnv(env = process.env, keysDir) {
  if (!isObj(env))
    throw new TypeError('sentLogFileFromEnv env must be an object');
  if (!envBool(env, 'MB_SENT_LOG', true)) return null;
  const file = safeRead(env, 'MB_SENT_LOG_FILE');
  if (!file.ok)
    throw new TypeError('sentLogFileFromEnv MB_SENT_LOG_FILE unreadable');
  if (file.value !== undefined) {
    if (typeof file.value !== 'string' || !file.value)
      throw new TypeError(
        'sentLogFileFromEnv MB_SENT_LOG_FILE must be a non-empty string');
    return file.value;
  }
  if (typeof keysDir !== 'string' || !keysDir)
    throw new TypeError(
      'sentLogFileFromEnv: keysDir required when MB_SENT_LOG_FILE is unset');
  return path.join(path.dirname(keysDir), 'sent.jsonl');
}

// Append one outcome line. Never throws into the send path: a log
// failure is reported through `log` (label only) and returns false.
function appendSentLog(file, entry, log = console.error) {
  if (!file || !isObj(entry)) return false;
  const field = (f) => {
    const r = safeRead(entry, f);
    return r.ok ? r.value : undefined;
  };
  const mid = metaStr(field('mid'));
  if (!mid) return false; // no mid, nothing reconcilable
  const msRaw = field('ms');
  const row = {
    ts: new Date().toISOString(),
    mid,
    to: metaStr(field('to')),
    ackedBy: metaStr(field('ackedBy')),
    kind: metaStr(field('kind'), 32),
    status: metaStr(field('status'), 32) || 'acked',
    ms: Number.isFinite(msRaw) && msRaw >= 0 ? Math.round(msRaw) : null,
  };
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.appendFileSync(file, JSON.stringify(row) + '\n', { mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch { /* pre-existing wide file */ }
    return true;
  } catch (e) {
    try {
      log('警告：sent.jsonl 写入失败 (sent-log, mid=' + mid + ')（' +
        require('./err-label').brokerErrLabel(e) + '）');
    } catch { /* logging must not break sending */ }
    return false;
  }
}

// Convenience for daemon/send/listen: resolve the file once, return
// a fire-and-forget recorder (no-op when disabled/misconfigured --
// a bad MB_SENT_LOG_FILE warns once here, never blocks a send).
function makeSentLogger(env, keysDir, log = console.error) {
  let file = null;
  try { file = sentLogFileFromEnv(env, keysDir); }
  catch (e) {
    try {
      log('警告：sent.jsonl 配置不合法，本次不记发送日志（' +
        require('./err-label').brokerErrLabel(e) + '）');
    } catch { /* ignore */ }
  }
  return (entry) => appendSentLog(file, entry, log);
}

module.exports = { sentLogFileFromEnv, appendSentLog, makeSentLogger };
