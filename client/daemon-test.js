// Daemon IPC tests with an unreachable broker: ping/status, send
// queues write-ahead instead of losing the message, stop exits.
// No real broker/topic/keys: temp keys generated per run.
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto');
const { spawn, execFile } = require('child_process');
const assert = require('assert');
const { socketPathFromEnv, request, daemonRunning } = require('./daemon');

function genKeys(dir, name) {
  const x = crypto.generateKeyPairSync('x25519');
  const ed = crypto.generateKeyPairSync('ed25519');
  fs.writeFileSync(path.join(dir, name + '-x25519-private.pem'),
    x.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(path.join(dir, name + '-ed25519-private.pem'),
    ed.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  return {
    x25519: x.publicKey.export({ type: 'spki', format: 'pem' }),
    ed25519: ed.publicKey.export({ type: 'spki', format: 'pem' }),
  };
}
const run = (args, env, input) => new Promise((resolve) => {
  const p = execFile(process.execPath,
    [path.join(__dirname, 'daemon.js'), ...args],
    { env }, (err, stdout, stderr) =>
      resolve({ code: err ? err.code : 0, stdout, stderr }));
  if (input !== undefined) p.stdin.end(input); else p.stdin.end();
});

(async () => {
  let passed = 0;
  const check = (name, fn) => { fn(); passed++; console.log('ok - ' + name); };

  check('socket path env override', () => {
    assert.strictEqual(socketPathFromEnv({ MB_DAEMON_SOCKET: '/tmp/x.sock' }),
      '/tmp/x.sock');
    assert.ok(socketPathFromEnv({ MB_KEYS_DIR: '/tmp/a/keys' })
      .endsWith(path.join('a', 'daemon.sock')));
  });

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-daemon-test-'));
  const keysDir = path.join(root, 'keys');
  fs.mkdirSync(keysDir, { recursive: true });
  genKeys(keysDir, 'mua');
  fs.writeFileSync(path.join(keysDir, 'miumiu-public-keys.json'),
    JSON.stringify(genKeys(root, 'peer')));
  const env = { ...process.env,
    MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
    MB_KEYS_DIR: keysDir, MB_INBOX: path.join(root, 'inbox'),
    MB_BROKER: 'wss://127.0.0.1:9/mqtt', HTTPS_PROXY: '',
    MB_DAEMON_SOCKET: path.join(root, 'daemon.sock') };
  delete env.MB_ROOM;

  const daemon = spawn(process.execPath,
    [path.join(__dirname, 'daemon.js')], { env });
  let daemonErr = '';
  daemon.stderr.on('data', d => { daemonErr += d; });
  try {
    for (let i = 0; i < 50 && !(await daemonRunning(env.MB_DAEMON_SOCKET)); i++)
      await new Promise(r => setTimeout(r, 100));
    check('daemon starts and answers ping', () => {
      assert.ok(daemonErr.includes('[daemon]'), daemonErr);
    });
    const status = await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
    check('status shape', () => {
      assert.strictEqual(status.ok, true);
      assert.strictEqual(status.connected, false); // broker unreachable
      assert.strictEqual(status.lastPeerBinding, null);
      assert.strictEqual(status.queueRemaining, 0);
    });
    const sent = await run(['send'], env, 'hello daemon');
    check('send with broker down queues (exit 4)', () => {
      assert.strictEqual(sent.code, 4, sent.stdout + sent.stderr);
      assert.ok(sent.stdout.includes('queued'));
    });
    const status2 = await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
    check('queued item persisted ciphertext-only', () => {
      assert.strictEqual(status2.queueRemaining, 1);
      const q = fs.readFileSync(path.join(root, 'outbox-queue.json'), 'utf8');
      assert.ok(!q.includes('hello daemon'));
      assert.ok(q.includes('payload='));
    });
    const bad = await request(env.MB_DAEMON_SOCKET, { cmd: 'nope' }, 5000);
    check('unknown cmd rejected', () => assert.strictEqual(bad.ok, false));
    const stopped = await run(['stop'], env);
    check('stop accepted', () => assert.strictEqual(stopped.code, 0));
    await new Promise(r => daemon.on('exit', r));
    check('daemon exited and socket removed', () => {
      assert.ok(!fs.existsSync(env.MB_DAEMON_SOCKET));
    });
  } finally {
    try { daemon.kill('SIGKILL'); } catch (e) {}
  }

  // Group room in daemon: status epoch 0, group-rotate init (incl.
  // owner, who is not a pairwise peer) queues the distribution
  // write-ahead, then a room message queues under epoch 1.
  fs.writeFileSync(path.join(keysDir, 'owner-public-keys.json'),
    JSON.stringify({ from: 'owner', ...genKeys(root, 'owner') }));
  const genv = { ...env, MB_ROOM: 'test-room',
    MB_MEMBERS: 'mua,miumiu,owner',
    MB_DAEMON_SOCKET: path.join(root, 'daemon-group.sock'),
    MB_QUEUE_FILE: path.join(root, 'group-queue.json') };
  const gdaemon = spawn(process.execPath,
    [path.join(__dirname, 'daemon.js')], { env: genv });
  let gErr = '';
  gdaemon.stderr.on('data', d => { gErr += d; });
  try {
    for (let i = 0; i < 50 && !(await daemonRunning(genv.MB_DAEMON_SOCKET)); i++)
      await new Promise(r => setTimeout(r, 100));
    const gs = await request(genv.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
    check('daemon group status before rotation', () => {
      assert.strictEqual(gs.group.room, 'test-room');
      assert.strictEqual(gs.group.epoch, 0);
      assert.deepStrictEqual(gs.group.approved, ['mua', 'miumiu', 'owner']);
    });
    const rot = await request(genv.MB_DAEMON_SOCKET,
      { cmd: 'group-rotate', rotate: 'init',
        members: ['mua', 'miumiu', 'owner'] }, 5000);
    check('group-rotate init queues distribution, epoch 1', () => {
      assert.strictEqual(rot.ok, true, JSON.stringify(rot) + gErr);
      assert.strictEqual(rot.queued, true); // broker down
      assert.strictEqual(rot.group.epoch, 1);
      assert.deepStrictEqual(rot.group.members, ['miumiu', 'mua', 'owner']);
      const q = fs.readFileSync(genv.MB_QUEUE_FILE, 'utf8');
      assert.ok(q.includes('group-key') && q.includes('room:test-room'));
      const ring = JSON.parse(fs.readFileSync(
        path.join(keysDir, 'test-room-group.json'), 'utf8'));
      assert.strictEqual(ring.currentEpoch, 1);
    });
    const gsend = await request(genv.MB_DAEMON_SOCKET,
      { cmd: 'send', group: true, body: 'hello room' }, 5000);
    check('group send queues ciphertext-only room message', () => {
      assert.strictEqual(gsend.ok, true, JSON.stringify(gsend));
      assert.strictEqual(gsend.queued, true);
      const q = fs.readFileSync(genv.MB_QUEUE_FILE, 'utf8');
      assert.ok(q.includes('group-msg') && !q.includes('hello room'));
    });
    await request(genv.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
    await new Promise(r => gdaemon.on('exit', r));
  } finally {
    try { gdaemon.kill('SIGKILL'); } catch (e) {}
    fs.rmSync(root, { recursive: true, force: true });
  }
  console.log(`daemon-test: ${passed} passed`);
})().catch((e) => { console.error(e); process.exit(1); });
