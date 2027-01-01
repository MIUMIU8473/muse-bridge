// owner/web/serve.js: loopback-only server for the owner viewer.
// The one config file (~/.muse-bridge/owner.config.json) carries the
// private topic and is served live; generated config.local.* copies
// in the web dir must be ignored. Non-loopback binds are refused.
const fs = require('fs'), os = require('os'), path = require('path');
const assert = require('assert');
const { createServer, parseArgs } = require('./web/serve');

let passed = 0;
const check = async (n, fn) => { await fn(); passed++; console.log('ok - ' + n); };

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-web-serve-'));
  fs.writeFileSync(path.join(dir, 'index.html'), '<html>viewer</html>');
  // Stale generated copies: must never be served again.
  fs.writeFileSync(path.join(dir, 'config.local.json'), '{"topic":"STALE"}');
  fs.writeFileSync(path.join(dir, 'config.local.js'),
    'window.MB_OWNER_CONFIG={topic:"STALE"};');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-owner-home-'));
  fs.mkdirSync(path.join(home, '.muse-bridge', 'keys'), { recursive: true });
  const canonical = path.join(home, '.muse-bridge', 'owner.config.json');
  fs.writeFileSync(canonical, JSON.stringify({
    broker: 'wss://broker.example.com:8084/mqtt', topic: 'live-topic-123456',
    rooms: ['muc-3', 'muc-chat-1'],
    roomMembers: { 'muc-3': ['rust', 'owner'], 'muc-chat-1': ['miumiu', 'owner'] },
    privPem: 'SECRET-PRIVATE' }));
  fs.writeFileSync(path.join(home, '.muse-bridge', 'keys',
    'rust-public-keys.json'),
    JSON.stringify({ from: 'rust', x25519: 'xp', ed25519: 'ep' }));
  fs.writeFileSync(path.join(dir, 'style.css'), 'body{}');
  fs.writeFileSync(path.join(dir, 'view.js'), 'const MBView={};');
  fs.writeFileSync(path.join(dir, 'protocol.js'), 'const MB={};');
  fs.writeFileSync(path.join(dir, 'gen-config.js'), 'secret-script');
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'do not serve');
  const server = createServer(dir, { env: {}, cwd: dir, repoRoot: dir, home });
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
      const cfgBody = await cfg.clone().text();
      assert.ok(cfgBody.includes('live-topic-123456'), 'canonical topic served');
      assert.ok(!cfgBody.includes('STALE'), 'stale copy ignored');
      assert.ok(!cfgBody.includes('SECRET-PRIVATE'), 'private field stripped');
      const parsed = JSON.parse(cfgBody);
      assert.deepStrictEqual(parsed.rooms, ['muc-3', 'muc-chat-1']);
      assert.deepStrictEqual(parsed.memberKeys,
        [{ from: 'rust', x25519: 'xp', ed25519: 'ep' }]);
      const js = await fetch(base + '/config.local.js');
      assert.strictEqual(js.status, 200);
      assert.strictEqual(js.headers.get('cache-control'), 'no-store');
      assert.ok((await js.text()).includes('live-topic-123456'));
      const css = await fetch(base + '/style.css');
      assert.strictEqual(css.status, 200);
      assert.match(css.headers.get('content-type'), /text\/css/);
      const view = await fetch(base + '/view.js');
      assert.strictEqual(view.status, 200);
      assert.match(view.headers.get('content-type'), /text\/javascript/);
      const protocol = await fetch(base + '/protocol.js');
      assert.strictEqual(protocol.status, 200);
      assert.match(protocol.headers.get('content-type'), /text\/javascript/);
    });
    await check('editing the one file takes effect without regeneration', async () => {
      const c = JSON.parse(fs.readFileSync(canonical, 'utf8'));
      c.rooms = ['muc-3'];
      fs.writeFileSync(canonical, JSON.stringify(c));
      const parsed = await (await fetch(base + '/config.local.json')).json();
      assert.strictEqual(parsed.room, 'muc-3');
      assert.strictEqual(parsed.rooms, undefined);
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
    await check('private PEM in a public field is 500, never served', async () => {
      const good = fs.readFileSync(canonical, 'utf8');
      const fakePriv = '-----BEGIN PRIVATE KEY-----\\nFAKE-MARKER\\n' +
        '-----END PRIVATE KEY-----';
      const c = JSON.parse(good);
      c.memberKeys = [{ from: 'lua', x25519: fakePriv, ed25519: 'ep' }];
      fs.writeFileSync(canonical, JSON.stringify(c));
      try {
        const res = await fetch(base + '/config.local.json');
        assert.strictEqual(res.status, 500);
        const body = await res.text();
        assert.ok(!body.includes('FAKE-MARKER'), 'material must not be served');
        assert.ok(!body.includes('BEGIN'), 'PEM header must not be served');
        assert.match(body, /public-key field/);
      } finally {
        fs.writeFileSync(canonical, good);
      }
      const ok = await fetch(base + '/config.local.json');
      assert.strictEqual(ok.status, 200, 'server survives the refusal');
    });
    await check('non-GET is 405', async () => {
      const r = await fetch(base + '/', { method: 'POST' });
      assert.strictEqual(r.status, 405);
    });
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(home, { recursive: true, force: true });
  }
  console.log('web-serve-test: ' + passed + ' passed');
})().catch((e) => { console.error(e); process.exit(1); });
