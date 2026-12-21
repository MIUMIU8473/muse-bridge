// Reject documentation placeholder brokers copied verbatim
// (wss://broker.example.com/...): connecting only fails obscurely and
// newcomers cannot tell "not configured" from a network fault.
function isPlaceholderBroker(broker) {
  if (typeof broker !== 'string') return false;
  if (/<[^>]*>/.test(broker) || /(^|[^a-z])replace-with([^a-z]|$)/i.test(broker))
    return true;
  let host;
  try { host = new URL(broker).hostname.toLowerCase(); } catch { return false; }
  // G44: a trailing dot (example.com.) is the same host; strip it,
  // and compare with an explicit loop so a hijacked
  // Array.prototype.some/includes/endsWith cannot flip the verdict.
  while (host.length > 0 && host[host.length - 1] === '.')
    host = host.slice(0, host.length - 1);
  const domains = ['example.com', 'example.org', 'example.net'];
  for (let i = 0; i < domains.length; i++) {
    const d = domains[i];
    if (host === d) return true;
    if (host.length > d.length &&
        host.slice(host.length - d.length - 1) === '.' + d) return true;
  }
  return false;
}
// S4 (security fix): plaintext ws:// is rejected by default -- the
// topic and all metadata would travel in clear. Only an explicit
// MB_ALLOW_PLAINTEXT_WS=1 opt-in (local/dev brokers) allows it.
function brokerError(broker, allowPlaintext) {
  // Non-string / blank / padded values read as unset (G25): a
  // truthy non-string used to pass as a valid broker.
  if (typeof broker !== 'string' || broker.trim() === '' ||
      broker !== broker.trim())
    return '未设置 MB_BROKER';
  if (broker.length > 2048) return 'MB_BROKER 过长（上限 2048）';
  if (isPlaceholderBroker(broker))
    return 'MB_BROKER 还是文档占位值，请换成真实 broker 地址';
  // G44: runtime must match doctor -- only ws/wss URLs with a host,
  // no whitespace/control anywhere (mqtt:// plaintext, bare hosts
  // and http(s) now fail fast with fixed wording, never echoed).
  if (/[\s\u0000-\u001f\u007f]/.test(broker))
    return 'MB_BROKER 格式不对，应为 wss:// 地址';
  let url;
  try { url = new URL(broker); } catch (e) {
    return 'MB_BROKER 格式不对，应为 wss:// 地址';
  }
  // G56: scheme is case-insensitive (WSS:// is legal); port 0 and
  // any fragment (including a bare '#', where url.hash reads '')
  // are rejected with the same fixed wording.
  if ((url.protocol !== 'ws:' && url.protocol !== 'wss:') ||
      url.hostname === '' || url.port === '0' ||
      broker.includes('#') || !/^wss?:\/\/[^/\s]/i.test(broker))
    return 'MB_BROKER 格式不对，应为 wss:// 地址';
  if (url.protocol === 'ws:' && allowPlaintext !== true)
    return 'MB_BROKER 明文 ws:// 已禁用，请改 wss://（本地开发确需明文设 MB_ALLOW_PLAINTEXT_WS=1）';
  return null;
}
const DEFAULT_BROKER = 'wss://broker.emqx.io:8084/mqtt';
// Explicit placeholder fails fast; unset keeps the default fallback.
function resolveBroker(env = process.env, explicit) {
  if (!env || typeof env !== 'object') env = {};
  // G44: only undefined counts as absent. A present explicit value
  // (empty string / 0 / false / null / NaN) is a config error, not
  // a silent fallback to the public default broker; callers pass
  // undefined when they have no broker. Env keeps its old meaning:
  // unset or empty string = not configured (default), while a
  // present non-string env value errors instead of falling back.
  let broker = explicit;
  if (broker === undefined) {
    // G32: a hostile env getter is a config error with fixed
    // wording -- never echo the original error, never silently
    // fall back to the default broker.
    try { broker = env.MB_BROKER; }
    catch (e) {
      throw new Error('MB_BROKER 不是合法字符串，请换成真实 broker 地址');
    }
    if (broker === undefined || broker === '') return DEFAULT_BROKER;
  }
  if (typeof broker !== 'string')
    throw new Error('MB_BROKER 不是合法字符串，请换成真实 broker 地址');
  let allowPlaintext = false;
  try { allowPlaintext = env.MB_ALLOW_PLAINTEXT_WS === '1'; } catch { allowPlaintext = false; }
  const err = brokerError(broker, allowPlaintext);
  if (err) throw new Error(err);
  return broker;
}
function resolveBrokerOrExit(env = process.env, explicit) {
  try { return resolveBroker(env, explicit); }
  catch (e) { console.error('错误：' + e.message); process.exit(1); }
}
// MQTT library errors can embed the broker URL (user:pass, topic),
// and inbound peer errors can embed peer-controlled strings; logs and
// health only ever get a whitelisted error code/name, never the
// message. A peer-built non-Error can carry arbitrary code/name
// strings, so anything off-format reports as 'unknown' (fs codes like
// ENOENT/EACCES pass the code whitelist and stay visible).
const ERR_NAMES = ['Error', 'EvalError', 'RangeError', 'ReferenceError',
  'SyntaxError', 'TypeError', 'URIError', 'AggregateError'];
// Errno snapshot at load plus the mqtt library's own code; custom
// codes deliberately degrade to the name/'unknown' (G44).
const ERR_CODES = (() => {
  const list = ['SOCKS'];
  try {
    const errno = require('os').constants.errno;
    const keys = Object.keys(errno);
    for (let i = 0; i < keys.length; i++) list.push(keys[i]);
  } catch (e) { /* snapshot unavailable: mqtt code only */ }
  return list;
})();
function inList(list, value) {
  for (let i = 0; i < list.length; i++)
    if (list[i] === value) return true;
  return false;
}
function brokerErrLabel(e) {
  // Per-field fallback (batch G32): a throwing code getter still
  // lets a valid name through and vice versa; both bad reads as
  // 'unknown'. Judgment surface never throws into a log call.
  const field = (name) => { try { return e && e[name]; }
    catch (err) { return undefined; } };
  const code = field('code'), name = field('name');
  // G44: allowlist only -- a peer-chosen uppercase code or *Error
  // name no longer echoes; off-list reads as 'unknown' (a valid
  // built-in name still shows when only the code is off-list).
  if (typeof code === 'string' && inList(ERR_CODES, code)) return code;
  if (typeof name === 'string' && inList(ERR_NAMES, name)) return name;
  return 'unknown';
}
// Crash-log stack: the head is the whitelist label and only a
// strictly validated frame position survives. Function names are
// dropped; node: frames are dropped too (free-form segment, low
// diagnosis value); a position must be an absolute /
// drive-letter path to a file that exists on this machine, ending
// :line:column. Any other line -- including a forged
// '    at <peer string>' continuation of a multi-line error
// message, or a forged path naming a nonexistent file -- never
// echoes. A non-Error throw reports 'unknown'.
const FRAME_POS =
  /(?:\((.+:\d+:\d+)\)|^\s+at\s+(?:async\s+)?(\S+:\d+:\d+))\s*$/;
function stackLabel(e) {
  let stack;
  try { stack = e && e.stack; } catch (err) { stack = undefined; }
  const frames = typeof stack === 'string'
    ? stack.slice(0, 65536).split('\n').slice(0, 64).map((l) => {
        const m = FRAME_POS.exec(l);
        const pos = m && (m[1] || m[2]);
        if (!pos) return null;
        if (!/^(?:\/|node:|[A-Za-z]:[\\/])/.test(pos) ||
            !/\.(?:js|cjs|mjs|json):\d+:\d+$/.test(pos)) return null;
        try {
          return require('fs').existsSync(pos.replace(/:\d+:\d+$/, ''))
            ? '    at ' + pos : null;
        } catch { return null; }
      }).filter(Boolean).slice(0, 32).join('\n')
    : '';
  return brokerErrLabel(e) + (frames ? '\n' + frames : '');
}
module.exports = { isPlaceholderBroker, brokerError, resolveBroker,
  resolveBrokerOrExit, DEFAULT_BROKER, brokerErrLabel, stackLabel };
