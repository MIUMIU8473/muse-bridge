// Proxy probe: reachable/not + error class + hash only, fake
// endpoints only; the endpoint value must never appear in output.
const assert = require('assert');
const net = require('net');
const {
  classifyProbeError, proxyEndpoint, probeProxy,
  targetFromBroker, probeConnect,
} = require('./proxy-probe');
const { proxyHash } = require('./proxy-refresh');

let n = 0;
const pending = [];
const check = (name, fn) => {
  pending.push(Promise.resolve().then(fn).then(() => {
    n++; console.log('ok -', name);
  }));
};
const errWith = (code, message) => {
  const e = new Error(message || code);
  e.code = code;
  return e;
};

check('classify: timeout/refused/dns/unreachable/tls/auth/invalid/other', () => {
  assert.strictEqual(classifyProbeError(errWith('MB_PROBE_TIMEOUT')), 'timeout');
  assert.strictEqual(classifyProbeError(errWith('ETIMEDOUT')), 'timeout');
  assert.strictEqual(classifyProbeError(errWith('ECONNREFUSED')), 'refused');
  assert.strictEqual(classifyProbeError(errWith('ENOTFOUND')), 'dns');
  assert.strictEqual(classifyProbeError(errWith('EAI_AGAIN')), 'dns');
  assert.strictEqual(classifyProbeError(errWith('EHOSTUNREACH')), 'unreachable');
  assert.strictEqual(classifyProbeError(errWith('ENETUNREACH')), 'unreachable');
  assert.strictEqual(classifyProbeError(errWith('ERR_TLS_CERT_ALTNAME_INVALID')), 'tls');
  assert.strictEqual(classifyProbeError(Object.assign(errWith('X'), { statusCode: 407 })), 'auth');
  assert.strictEqual(classifyProbeError(errWith('MB_PROBE_INVALID')), 'invalid');
  assert.strictEqual(classifyProbeError(errWith('EWHATEVER')), 'other');
  assert.strictEqual(classifyProbeError(null), 'other');
});

check('endpoint: host/port only, credentials dropped, bad shapes null', () => {
  assert.deepStrictEqual(
    proxyEndpoint('http://user:pass@127.0.0.1:8080/path'),
    { host: '127.0.0.1', port: 8080 });
  assert.deepStrictEqual(proxyEndpoint('http://proxy.example'),
    { host: 'proxy.example', port: 80 });
  assert.deepStrictEqual(proxyEndpoint('https://proxy.example'),
    { host: 'proxy.example', port: 443 });
  assert.strictEqual(proxyEndpoint('socks5://127.0.0.1:1080'), null);
  assert.strictEqual(proxyEndpoint('not a url'), null);
  assert.strictEqual(proxyEndpoint(''), null);
  assert.strictEqual(proxyEndpoint(null), null);
});

check('reachable: local TCP server, result carries no endpoint', async () => {
  const srv = net.createServer((s) => s.destroy());
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const proxy = 'http://user:secretpw@127.0.0.1:' + srv.address().port;
    const r = await probeProxy({ proxy, timeoutMs: 2000 });
    assert.strictEqual(r.reachable, true);
    assert.strictEqual(r.errorClass, null);
    assert.match(r.proxyHash, /^[0-9a-f]{64}$/);
    const out = JSON.stringify(r);
    assert.ok(!out.includes('127.0.0.1'), 'no host in output');
    assert.ok(!out.includes('secretpw'), 'no credential in output');
    assert.ok(!out.includes(String(srv.address().port)), 'no port');
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

check('refused: closed local port classifies refused', async () => {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  await new Promise((r) => srv.close(r));
  const r = await probeProxy({
    proxy: 'http://127.0.0.1:' + port, timeoutMs: 2000,
  });
  assert.strictEqual(r.reachable, false);
  assert.strictEqual(r.errorClass, 'refused');
});

check('timeout/auth via injected connect, hash passthrough', async () => {
  const hash = proxyHash({ proxy: 'http://127.0.0.1:9', nodeUseEnvProxy: '1' });
  const t = await probeProxy({
    proxy: 'http://127.0.0.1:9', hash,
    connectImpl: async () => { throw errWith('MB_PROBE_TIMEOUT'); },
  });
  assert.deepStrictEqual(
    { reachable: t.reachable, errorClass: t.errorClass, proxyHash: t.proxyHash },
    { reachable: false, errorClass: 'timeout', proxyHash: hash });
  const a = await probeProxy({
    proxy: 'http://127.0.0.1:9',
    connectImpl: async () => { throw errWith('MB_PROBE_AUTH'); },
  });
  assert.strictEqual(a.errorClass, 'auth');
});

check('no-proxy and invalid never attempt a connect', async () => {
  let calls = 0;
  const connectImpl = async () => { calls++; };
  assert.strictEqual(
    (await probeProxy({ proxy: null, connectImpl })).errorClass, 'no-proxy');
  assert.strictEqual(
    (await probeProxy({ proxy: '', connectImpl })).errorClass, 'no-proxy');
  assert.strictEqual(
    (await probeProxy({ proxy: '::bad::', connectImpl })).errorClass, 'invalid');
  assert.strictEqual(calls, 0);
});

check('connect target: broker URL to host/port/class only', () => {
  assert.deepStrictEqual(targetFromBroker('wss://broker.example/mqtt'),
    { host: 'broker.example', port: 443, targetClass: 'broker-wss' });
  assert.deepStrictEqual(
    targetFromBroker('wss://user:pw@broker.example:8084/mqtt'),
    { host: 'broker.example', port: 8084, targetClass: 'broker-wss' });
  assert.strictEqual(targetFromBroker('https://broker.example'), null);
  assert.strictEqual(targetFromBroker(''), null);
  assert.strictEqual(targetFromBroker(null), null);
});

const fakeProxy = (statusLine) => new Promise((resolve) => {
  const seen = [];
  const srv = net.createServer((sock) => {
    let buf = '';
    sock.on('data', (c) => {
      buf += c.toString('latin1');
      if (buf.includes('\r\n\r\n')) {
        seen.push(buf);
        sock.end(statusLine + '\r\nContent-Length: 0\r\n\r\n');
      }
    });
  });
  srv.listen(0, '127.0.0.1', () => resolve({ srv, seen }));
});

check('connect 200: reachable, auth sent, nothing echoed', async () => {
  const { srv, seen } = await fakeProxy('HTTP/1.1 200 Connection Established');
  try {
    const r = await probeConnect({
      proxy: 'http://user:secretpw@127.0.0.1:' + srv.address().port,
      broker: 'wss://broker-secret.example:8084/mqtt',
      timeoutMs: 2000,
    });
    assert.strictEqual(r.reachable, true);
    assert.strictEqual(r.errorClass, null);
    assert.strictEqual(r.targetClass, 'broker-wss');
    assert.match(seen[0], /^CONNECT broker-secret\.example:8084 HTTP\/1\.1/);
    assert.match(seen[0], /Proxy-Authorization: Basic /);
    const out = JSON.stringify(r);
    for (const leak of ['127.0.0.1', 'secretpw', 'broker-secret',
        String(srv.address().port), '8084'])
      assert.ok(!out.includes(leak), 'no leak: ' + leak);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

check('connect 407 auth / 403 other / refused', async () => {
  for (const [line, cls] of [
      ['HTTP/1.1 407 Proxy Authentication Required', 'auth'],
      ['HTTP/1.1 403 Forbidden', 'other']]) {
    const { srv } = await fakeProxy(line);
    try {
      const r = await probeConnect({
        proxy: 'http://127.0.0.1:' + srv.address().port,
        broker: 'wss://broker.example/mqtt', timeoutMs: 2000,
      });
      assert.strictEqual(r.reachable, false);
      assert.strictEqual(r.errorClass, cls);
    } finally {
      await new Promise((r) => srv.close(r));
    }
  }
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  await new Promise((r) => srv.close(r));
  const r = await probeConnect({
    proxy: 'http://127.0.0.1:' + port,
    broker: 'wss://broker.example/mqtt', timeoutMs: 2000,
  });
  assert.strictEqual(r.errorClass, 'refused');
});

check('connect timeout/tls via injected handshake; bad inputs idle', async () => {
  let calls = 0;
  const thrower = (code) => async () => { calls++; throw errWith(code); };
  const base = { proxy: 'http://127.0.0.1:9',
    broker: 'wss://broker.example/mqtt' };
  assert.strictEqual((await probeConnect({ ...base,
    handshakeImpl: thrower('MB_PROBE_TIMEOUT') })).errorClass, 'timeout');
  assert.strictEqual((await probeConnect({ ...base,
    handshakeImpl: thrower('ERR_TLS_CERT_ALTNAME_INVALID') }))
    .errorClass, 'tls');
  assert.strictEqual((await probeConnect({ proxy: null,
    broker: base.broker, handshakeImpl: thrower('X') }))
    .errorClass, 'no-proxy');
  assert.strictEqual((await probeConnect({ ...base, broker: '::bad::',
    handshakeImpl: thrower('X') })).errorClass, 'invalid');
  assert.strictEqual(calls, 2);
});

(async () => {
  for (const p of pending) await p;
  console.log('proxy-probe: ' + n + ' ok');
})().catch((e) => { console.error(e); process.exit(1); });
