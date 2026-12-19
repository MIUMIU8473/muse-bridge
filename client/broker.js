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
// MQTT library errors can embed the broker URL (user:pass, topic);
// logs/health only ever get the error code/name, never the message.
function brokerErrLabel(e) {
  return (e && (e.code || e.name)) || 'Error';
}
module.exports = { isPlaceholderBroker, brokerError, resolveBroker,
  resolveBrokerOrExit, DEFAULT_BROKER, brokerErrLabel };
