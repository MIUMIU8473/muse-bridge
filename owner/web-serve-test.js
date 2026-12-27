// owner/web/serve.js: loopback-only static server for the owner viewer.
// The directory holds config.local.* with the private topic, so the
// server must refuse non-loopback binds and serve an allowlist only.
const fs = require('fs'), os = require('os'), path = require('path');
const assert = require('assert');
const { createServer, parseArgs } = require('./web/serve');

let passed = 0;
const check = async (n, fn) => { await fn(); passed++; console.log('ok - ' + n); };

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-web-serve-'));
  fs.writeFileSync(path.join(dir, 'index.html'), '<html>viewer</html>');
  fs.writeFileSync(path.join(dir, 'config.local.json'), '{"topic":"x"}');
  fs.writeFileSync(path.join(dir, 'config.local.js'), 'window.MB_OWNER_CONFIG={};');
  fs.writeFileSync(path.join(dir, 'style.css'), 'body{}');
  fs.writeFileSync(path.join(dir, 'view.js'), 'const MBView={};');
  fs.writeFileSync(path.join(dir, 'gen-config.js'), 'secret-script');
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'do not serve');
  const server = createServer(dir);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;
  try {
    await check('binds loopback only', async () => {
      assert.strictEqual(server.address().address, '127.0.0.1');
    });
    await check('non-loopback --host is refused', async () => {
      for (const h of ['0.0.0.0', '192.168.1.10', '::', 'example.com'])
        assert.throws(() => parseArgs(['--host', h]), /非回环/, h);
      assert.strictEqual(parseArgs([]).host, '127.0.0.1');
      assert.strictEqual(parseArgs(['--port', '0']).port, 0);
      assert.throws(() => parseArgs(['--port', '99999']), /--port/);
      assert.throws(() => parseArgs(['--nope']), /未知参数/);
    });
    await check('serves index and local config, config is no-store', async () => {
      const idx = await fetch(base + '/');
      assert.strictEqual(idx.status, 200);
      assert.match(await idx.text(), /viewer/);
      const cfg = await fetch(base + '/config.local.json');
      assert.strictEqual(cfg.status, 200);
      assert.strictEqual(cfg.headers.get('cache-control'), 'no-store');
      assert.strictEqual(cfg.headers.get('x-content-type-options'), 'nosniff');
      const js = await fetch(base + '/config.local.js');
      assert.strictEqual(js.status, 200);
      assert.strictEqual(js.headers.get('cache-control'), 'no-store');
      const css = await fetch(base + '/style.css');
      assert.strictEqual(css.status, 200);
      assert.match(css.headers.get('content-type'), /text\/css/);
      const view = await fetch(base + '/view.js');
      assert.strictEqual(view.status, 200);
      assert.match(view.headers.get('content-type'), /text\/javascript/);
    });
    await check('allowlist only: scripts, notes, listing, traversal are 404', async () => {
      for (const p of ['/gen-config.js', '/notes.txt', '/serve.js',
        '/../package.json', '/%2e%2e/package.json',
        '/config.local.json/..%2fgen-config.js', '/nope'])
        assert.strictEqual((await fetch(base + p)).status, 404, p);
    });
    await check('non-loopback Host (DNS rebinding) is 403', async () => {
      const http = require('http');
      const status = await new Promise((resolve, reject) => {
        const req = http.get(base + '/config.local.json',
          { headers: { Host: 'evil.example.com' } },
          (res) => { res.resume(); resolve(res.statusCode); });
        req.on('error', reject);
      });
      assert.strictEqual(status, 403);
    });
    await check('non-GET is 405', async () => {
      const r = await fetch(base + '/', { method: 'POST' });
      assert.strictEqual(r.status, 405);
    });
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
  console.log('web-serve-test: ' + passed + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
