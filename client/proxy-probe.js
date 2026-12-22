'use strict';
// Proxy endpoint reachability probe (spec: deploy/README.md,
// measured 2026-12-22). Answers one question -- can THIS process
// context (exec session vs transient systemd unit) open a TCP
// connection to the proxy endpoint in proxy.env -- and reports
// only reachable/not plus an error class and the proxyHash, so
// two runs can prove they probed the same proxy without the
// endpoint value ever being printed, logged, or sent. A failed
// probe is a measurement, never a trigger: nothing here retries
// takeover or touches the daemon/guardian state.
const net = require('net');
const { resolveColdStartProxy, proxyHash } = require('./proxy-refresh');

const DEFAULT_TIMEOUT_MS = 5000;
const ERROR_CLASSES = ['timeout', 'refused', 'tls', 'auth', 'dns',
  'unreachable', 'invalid', 'no-proxy', 'other'];

// Map a connect error to a coarse class. Only the class leaves
// this module; the raw message (can embed host:port) never does.
function classifyProbeError(err) {
  // Code/status only, never the message text: messages can embed
  // host:port, and the broker-test message census stays closed.
  const code = err && typeof err.code === 'string' ? err.code : '';
  const status = err && Number.isInteger(err.statusCode)
    ? err.statusCode : null;
  if (code === 'MB_PROBE_TIMEOUT' || code === 'ETIMEDOUT' ||
      code === 'ESOCKETTIMEDOUT') return 'timeout';
  if (code === 'ECONNREFUSED') return 'refused';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'dns';
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH' ||
      code === 'ECONNRESET' || code === 'EPIPE') return 'unreachable';
  if (/^ERR_TLS|^ERR_SSL|CERT_|UNABLE_TO_VERIFY|DEPTH_ZERO/.test(code))
    return 'tls';
  if (code === 'MB_PROBE_AUTH' || status === 407) return 'auth';
  if (code === 'MB_PROBE_INVALID') return 'invalid';
  return 'other';
}

// Parse the proxy URL down to host/port only. Credentials and
// path are dropped here and never reach the result object.
function proxyEndpoint(proxy) {
  if (typeof proxy !== 'string' || !proxy) return null;
  let u;
  try { u = new URL(proxy); } catch (e) { return null; }
  if (!/^https?:$/.test(u.protocol) || !u.hostname) return null;
  const port = u.port ? Number(u.port)
    : (u.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host: u.hostname, port };
}

function defaultConnect(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port });
    const timer = setTimeout(() => {
      const e = new Error('probe timeout');
      e.code = 'MB_PROBE_TIMEOUT';
      sock.destroy();
      reject(e);
    }, timeoutMs);
    sock.once('connect', () => {
      clearTimeout(timer);
      sock.destroy();
      resolve();
    });
    sock.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

// probeProxy({proxy, hash, timeoutMs, connectImpl}) ->
// {reachable, errorClass, proxyHash, ms}. reachable=true only on
// a completed TCP connect; errorClass=null then. No endpoint,
// credential, or error message is ever included.
async function probeProxy(opts = {}) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const hash = typeof o.hash === 'string' && /^[0-9a-f]{64}$/.test(o.hash)
    ? o.hash
    : proxyHash({ proxy: typeof o.proxy === 'string' ? o.proxy : null,
        nodeUseEnvProxy: null });
  const timeoutMs = Number.isInteger(o.timeoutMs) &&
    o.timeoutMs >= 100 && o.timeoutMs <= 60000
    ? o.timeoutMs : DEFAULT_TIMEOUT_MS;
  const t0 = Date.now();
  const done = (reachable, errorClass) => ({
    reachable, errorClass, proxyHash: hash, ms: Date.now() - t0,
  });
  if (typeof o.proxy !== 'string' || !o.proxy)
    return done(false, 'no-proxy');
  const ep = proxyEndpoint(o.proxy);
  if (!ep) return done(false, 'invalid');
  const connect = typeof o.connectImpl === 'function'
    ? o.connectImpl : defaultConnect;
  try {
    await connect(ep.host, ep.port, timeoutMs);
    return done(true, null);
  } catch (err) {
    return done(false, classifyProbeError(err));
  }
}

// CLI: node client/proxy-probe.js [--timeout-ms N]
// Reads the same proxy.env resolution as the daemon cold start
// (MB_PROXY_ENV override), prints one JSON line
// {reachable,errorClass,proxyHash,proxySource,ms} and exits
// 0 reachable / 4 not reachable / 2 usage. Run it unchanged in
// the exec session and inside a transient unit; equal proxyHash
// proves both probed the same proxy.
async function main(argv) {
  let timeoutMs = DEFAULT_TIMEOUT_MS;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--timeout-ms' &&
        /^\d+$/.test(argv[i + 1] || '')) {
      timeoutMs = Number(argv[++i]);
    } else {
      console.error('用法: node client/proxy-probe.js [--timeout-ms N]');
      return 2;
    }
  }
  const resolved = resolveColdStartProxy(process.env);
  const r = await probeProxy({
    proxy: resolved.state.proxy, hash: resolved.hash, timeoutMs,
  });
  console.log(JSON.stringify({ ...r, proxySource: resolved.source }));
  return r.reachable ? 0 : 4;
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    () => {
      console.log(JSON.stringify({
        reachable: false, errorClass: 'other',
        proxyHash: null, proxySource: 'none', ms: 0,
      }));
      process.exitCode = 4;
    });
}

module.exports = {
  DEFAULT_TIMEOUT_MS, ERROR_CLASSES,
  classifyProbeError, proxyEndpoint, probeProxy,
};
