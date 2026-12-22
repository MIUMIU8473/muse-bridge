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
const tls = require('tls');
const { resolveColdStartProxy, proxyHash } = require('./proxy-refresh');
const { resolveBroker } = require('./broker');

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

// CONNECT handshake probe (spec: deploy/README.md 2026-12-22).
// Same skeleton as the TCP probe, one layer up: issue an HTTP
// CONNECT through the proxy toward the broker target and report
// only reachable/not, the error class (timeout / refused /
// auth-407 / TLS / other, plus the TCP classes above), the
// proxyHash and the target *class* -- never the broker, proxy
// endpoint, or credential values. Proxy credentials, when the
// proxy URL carries them, travel only in the Proxy-Authorization
// header to the proxy itself. A failed probe never retries
// takeover; it only separates proxy session binding (unit
// CONNECT fails, exec succeeds) from a unit-env / WSS gap.
function proxyAuth(proxy) {
  if (typeof proxy !== 'string' || !proxy) return null;
  let u;
  try { u = new URL(proxy); } catch (e) { return null; }
  if (!u.username && !u.password) return null;
  let user, pass;
  try {
    user = decodeURIComponent(u.username);
    pass = decodeURIComponent(u.password);
  } catch (e) { return null; }
  return 'Basic ' +
    Buffer.from(user + ':' + pass, 'utf8').toString('base64');
}

function proxyIsTls(proxy) {
  try { return new URL(proxy).protocol === 'https:'; }
  catch (e) { return false; }
}

// Broker URL -> CONNECT target. Only host/port for the request
// line and a coarse class for the result; the URL itself (which
// may carry credentials/path) never reaches the result object.
function targetFromBroker(broker) {
  if (typeof broker !== 'string' || !broker) return null;
  let u;
  try { u = new URL(broker); } catch (e) { return null; }
  if (!/^wss?:$/.test(u.protocol) || !u.hostname) return null;
  const port = u.port ? Number(u.port)
    : (u.protocol === 'wss:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host: u.hostname, port,
    targetClass: u.protocol === 'wss:' ? 'broker-wss' : 'broker-ws' };
}

function defaultConnectHandshake(ep, useTls, auth, target, timeoutMs) {
  return new Promise((resolve, reject) => {
    const authority = target.host + ':' + target.port;
    let settled = false;
    const fail = (code, statusCode) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const e = new Error('connect probe failed');
      e.code = code;
      if (statusCode) e.statusCode = statusCode;
      sock.destroy();
      reject(e);
    };
    const timer = setTimeout(
      () => fail('MB_PROBE_TIMEOUT'), timeoutMs);
    const sock = useTls
      ? tls.connect({ host: ep.host, port: ep.port,
          servername: ep.host })
      : net.connect({ host: ep.host, port: ep.port });
    sock.once(useTls ? 'secureConnect' : 'connect', () => {
      sock.write('CONNECT ' + authority + ' HTTP/1.1\r\n' +
        'Host: ' + authority + '\r\n' +
        (auth ? 'Proxy-Authorization: ' + auth + '\r\n' : '') +
        'Proxy-Connection: close\r\n\r\n');
    });
    let buf = '';
    sock.on('data', (chunk) => {
      buf += chunk.toString('latin1');
      const m = /^HTTP\/1\.[01] (\d{3})/.exec(buf);
      if (!m) {
        if (buf.length > 8192) fail('MB_PROBE_OTHER');
        return;
      }
      const status = Number(m[1]);
      if (status >= 200 && status < 300) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        sock.destroy();
        resolve();
      } else if (status === 407) {
        fail('MB_PROBE_AUTH', 407);
      } else {
        fail('MB_PROBE_OTHER', status);
      }
    });
    sock.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    sock.once('close', () => fail('MB_PROBE_OTHER'));
  });
}

// probeConnect({proxy, hash, broker, timeoutMs, handshakeImpl})
// -> {reachable, errorClass, proxyHash, targetClass, ms}.
// handshakeImpl(ep, useTls, auth, target, timeoutMs) is the test
// seam, mirroring probeProxy's connectImpl.
async function probeConnect(opts = {}) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const hash = typeof o.hash === 'string' && /^[0-9a-f]{64}$/.test(o.hash)
    ? o.hash
    : proxyHash({ proxy: typeof o.proxy === 'string' ? o.proxy : null,
        nodeUseEnvProxy: null });
  const timeoutMs = Number.isInteger(o.timeoutMs) &&
    o.timeoutMs >= 100 && o.timeoutMs <= 60000
    ? o.timeoutMs : DEFAULT_TIMEOUT_MS;
  const target = targetFromBroker(o.broker);
  const t0 = Date.now();
  const done = (reachable, errorClass) => ({
    reachable, errorClass, proxyHash: hash,
    targetClass: target ? target.targetClass : null,
    ms: Date.now() - t0,
  });
  if (typeof o.proxy !== 'string' || !o.proxy)
    return done(false, 'no-proxy');
  const ep = proxyEndpoint(o.proxy);
  if (!ep || !target) return done(false, 'invalid');
  const handshake = typeof o.handshakeImpl === 'function'
    ? o.handshakeImpl : defaultConnectHandshake;
  try {
    await handshake(ep, proxyIsTls(o.proxy), proxyAuth(o.proxy),
      target, timeoutMs);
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
  let connect = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--timeout-ms' &&
        /^\d+$/.test(argv[i + 1] || '')) {
      timeoutMs = Number(argv[++i]);
    } else if (argv[i] === '--connect') {
      connect = true;
    } else {
      console.error('用法: node client/proxy-probe.js [--connect] [--timeout-ms N]');
      return 2;
    }
  }
  const resolved = resolveColdStartProxy(process.env);
  // --connect: same proxy resolution, same timeout, broker target
  // from the same MB_BROKER resolution as the daemon; only the
  // target class is reported. Run unchanged in exec and in a
  // transient unit; equal proxyHash + targetClass proves both
  // sides probed the same proxy toward the same target class.
  const r = connect
    ? await probeConnect({
        proxy: resolved.state.proxy, hash: resolved.hash,
        broker: resolveBroker(process.env), timeoutMs,
      })
    : await probeProxy({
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
  targetFromBroker, probeConnect,
};
