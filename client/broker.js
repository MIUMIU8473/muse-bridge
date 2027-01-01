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
const { brokerErrLabel, stackLabel } = require('./err-label');
module.exports = { isPlaceholderBroker, brokerError, resolveBroker,
  resolveBrokerOrExit, DEFAULT_BROKER, brokerErrLabel, stackLabel };
