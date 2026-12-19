// Reject documentation placeholder brokers copied verbatim
// (wss://broker.example.com/...): connecting only fails obscurely and
// newcomers cannot tell "not configured" from a network fault.
function isPlaceholderBroker(broker) {
  if (typeof broker !== 'string') return false;
  if (/<[^>]*>/.test(broker) || /(^|[^a-z])replace-with([^a-z]|$)/i.test(broker))
    return true;
  let host;
  try { host = new URL(broker).hostname.toLowerCase(); } catch { return false; }
  return ['example.com', 'example.org', 'example.net']
    .some(d => host === d || host.endsWith('.' + d));
}
function brokerError(broker) {
  if (!broker) return '未设置 MB_BROKER';
  if (isPlaceholderBroker(broker))
    return 'MB_BROKER 还是文档占位值，请换成真实 broker 地址';
  return null;
}
const DEFAULT_BROKER = 'wss://broker.emqx.io:8084/mqtt';
// Explicit placeholder fails fast; unset keeps the default fallback.
function resolveBroker(env = process.env, explicit) {
  const broker = explicit || (env && env.MB_BROKER);
  if (!broker) return DEFAULT_BROKER;
  if (isPlaceholderBroker(broker)) throw new Error(brokerError(broker));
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
function brokerErrLabel(e) {
  const code = e && e.code, name = e && e.name;
  if (typeof code === 'string' && /^[A-Z][A-Z0-9_]*$/.test(code)) return code;
  if (typeof name === 'string' && /^[A-Za-z]*Error$/.test(name)) return name;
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
  const frames = e && typeof e.stack === 'string'
    ? e.stack.split('\n').map((l) => {
        const m = FRAME_POS.exec(l);
        const pos = m && (m[1] || m[2]);
        if (!pos) return null;
        if (!/^(?:\/|node:|[A-Za-z]:[\\/])/.test(pos) ||
            !/\.(?:js|cjs|mjs|json):\d+:\d+$/.test(pos)) return null;
        try {
          return require('fs').existsSync(pos.replace(/:\d+:\d+$/, ''))
            ? '    at ' + pos : null;
        } catch { return null; }
      }).filter(Boolean).join('\n')
    : '';
  return brokerErrLabel(e) + (frames ? '\n' + frames : '');
}
module.exports = { isPlaceholderBroker, brokerError, resolveBroker,
  resolveBrokerOrExit, DEFAULT_BROKER, brokerErrLabel, stackLabel };
