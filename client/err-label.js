// Zero-dependency error labelling, split out of broker.js so
// low-level modules (atomic/queue/reliability) no longer
// reverse-depend on the broker module. broker.js re-exports
// both names for compatibility.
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
module.exports = { brokerErrLabel, stackLabel };
