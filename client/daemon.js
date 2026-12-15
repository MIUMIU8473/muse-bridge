// muse-bridge long-connection daemon (pairwise mode).
//
// Why: every one-shot send.js/listen.js run pays MQTT connect +
// subscribe (~1.5 s measured, client/bench.js) before any message
// moves. The daemon holds one subscribed MQTT connection and serves
// local clients over a Unix socket, so a send is just publish + ACK
// wait. It reuses the exact same client stack as send.js/listen.js:
// inner id/ts binding (crypto.js), encrypted inner ACK + read
// receipts (§5/§5.1), offline queue write-ahead + FIFO flush
// (outbox.js), persisted dedup, envelope replay window.
//
// Usage:
//   node client/daemon.js            serve (foreground)
//   node client/daemon.js ping       check a running daemon
//   node client/daemon.js status     JSON status (incl. whether the
//                                    peer's last payload carried the
//                                    inner id/ts binding)
//   node client/daemon.js stop       ask the daemon to exit
//   echo msg | node client/daemon.js send [--autostart]
//                                    send via daemon; prints
//                                    acked/queued/no-ack like send.js
//                                    (exit 0/4/4). --autostart spawns
//                                    a detached daemon first if none
//                                    is running (MB_DAEMON=0 disables).
// Env: same MB_* as send.js/listen.js, plus MB_DAEMON_SOCKET
// (default <state-dir>/daemon.sock, state dir = dirname(keys dir)).
// Multi-peer pairwise: MB_PEERS=alice,bob allowlists inbound peers
// (verified by sender; ACK/read encrypted back to the sender);
// MB_PEER is the default send target, IPC send accepts {to}.
// Group mode (MB_ROOM) is not served by the daemon yet; send.js /
// listen.js remain the group-mode entry points.
const fs = require('fs'), net = require('net'), os = require('os');
const path = require('path'), crypto = require('crypto');
const { spawn } = require('child_process');

function socketPathFromEnv(env = process.env) {
  if (env.MB_DAEMON_SOCKET) return env.MB_DAEMON_SOCKET;
  const { keysDirFromEnv } = require('./paths');
  return path.join(path.dirname(keysDirFromEnv(env)), 'daemon.sock');
}

// One newline-JSON request/response round trip to the daemon.
function request(socketPath, obj, timeoutMs = 90000) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(socketPath);
    let buf = '';
    const timer = setTimeout(() => {
      sock.destroy(); reject(new Error('daemon request timeout'));
    }, timeoutMs);
    sock.on('connect', () => sock.write(JSON.stringify(obj) + '\n'));
    sock.on('data', (chunk) => {
      buf += chunk;
      const i = buf.indexOf('\n');
      if (i < 0) return;
      clearTimeout(timer); sock.end();
      try { resolve(JSON.parse(buf.slice(0, i))); }
      catch (e) { reject(new Error('daemon bad response')); }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

async function daemonRunning(socketPath) {
  try {
    const r = await request(socketPath, { cmd: 'ping' }, 2000);
    return !!(r && r.ok);
  } catch (e) { return false; }
}

async function autostart(socketPath, env = process.env) {
  if (await daemonRunning(socketPath)) return true;
  const logPath = path.join(path.dirname(socketPath), 'daemon.log');
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  const log = fs.openSync(logPath, 'a', 0o600);
  const child = spawn(process.execPath, [__filename], {
    detached: true, stdio: ['ignore', log, log], env,
  });
  child.unref();
  for (let i = 0; i < 75; i++) {
    await new Promise(r => setTimeout(r, 200));
    try {
      const r = await request(socketPath, { cmd: 'status' }, 2000);
      if (r && r.ok && r.connected) return true;
      if (r && r.ok && i > 50) return true; // up but broker down: queue path
    } catch (e) {}
  }
  return daemonRunning(socketPath);
}

function serve() {
  const mqtt = require('mqtt');
  const { loadKeysMulti, peersFromEnv, keysForPeer, decryptText, encryptText, parsePayload } = require('./crypto');
  const { validateEnvelope, maxAgeFromEnv, innerMaxAgeFromEnv,
    requireBindingFromEnv } = require('./envelope');
  const { keysDirFromEnv, inboxFromEnv } = require('./paths');
  const { Dedup, sendWithRetry } = require('./reliability');
  const { AckTracker, flushQueue, enqueueMessage, openQueue,
    makePublish, nextFlushDelayMs } = require('./outbox');
  const { readReceiptsEnabled, pairwiseReadText } = require('./read');
  const envInt = (v, d) => {
    const n = parseInt(v || '', 10);
    return Number.isFinite(n) && n >= 0 ? n : d;
  };
  const topic = process.env.MB_TOPIC;
  const self = process.env.MB_SELF || 'mua';
  const peer = process.env.MB_PEER || 'miumiu';
  // Multi-peer pairwise: MB_PEERS allowlist for inbound (verify by
  // sender, ACK/read back to sender); MB_PEER is the default target.
  let peers;
  try { peers = peersFromEnv(process.env); }
  catch (e) { console.error('错误：' + e.message); process.exit(1); }
  if (!peers.includes(peer)) peers.unshift(peer);
  if (!topic) { console.error('错误：未设置 MB_TOPIC'); process.exit(1); }
  if (process.env.MB_ROOM) {
    console.error('错误：daemon 暂不支持群模式（MB_ROOM），请用 send.js/listen.js');
    process.exit(1);
  }
  const keysDir = keysDirFromEnv();
  const inbox = inboxFromEnv();
  const ackTimeoutMs = envInt(process.env.MB_ACK_TIMEOUT_MS, 6000) || 6000;
  const flushBudgetMs = envInt(process.env.MB_QUEUE_FLUSH_MS, 30000);
  const pollMs = envInt(process.env.MB_QUEUE_POLL_MS, 5000);
  let keys;
  try { keys = loadKeysMulti(keysDir, self, peers); }
  catch (e) { console.error('错误：无法加载密钥：' + e.message); process.exit(1); }
  let queue = null;
  try { queue = openQueue(process.env, keysDir); }
  catch (e) { console.error('警告：离线队列不可用：' + e.message); }
  const readEnabled = readReceiptsEnabled(process.env);
  const dedup = new Dedup(1000, process.env.MB_DEDUP === '0' ? {} :
    { file: process.env.MB_DEDUP_FILE ||
      path.join(path.dirname(keysDir), 'dedup.json') });
  const socketPath = socketPathFromEnv();
  const startedAt = new Date().toISOString();
  let connected = false, flushing = null, flushAgain = false;
  let lastPeerBinding = null, received = 0, sent = 0;
  let sendChain = Promise.resolve();

  const opts = { connectTimeout: 8000, reconnectPeriod: 1000, keepalive: 30 };
  if (process.env.HTTPS_PROXY) {
    const { HttpsProxyAgent } = require('https-proxy-agent');
    opts.wsOptions = { agent: new HttpsProxyAgent(process.env.HTTPS_PROXY) };
  }
  const client = mqtt.connect(
    process.env.MB_BROKER || 'wss://broker.emqx.io:8084/mqtt', opts);
  const tracker = new AckTracker({ keys, self, peer, peers,
    onRead: (readId, from) =>
      console.error('[已读] ' + from + ' 已读 ' + readId) });
  const publish = makePublish(client, topic, ackTimeoutMs);
  const waitAck = (id, ms) => tracker.waitAck(id, ms);

  function runFlush() {
    if (!queue || !connected) return Promise.resolve();
    if (flushing) { flushAgain = true; return flushing; }
    flushing = (async () => {
      try {
        do {
          flushAgain = false;
          const r = await flushQueue(queue, { publish, waitAck,
            timeoutMs: ackTimeoutMs, budgetMs: flushBudgetMs });
          if (r.sent.length)
            console.error('[离线队列] 已重发并收到 ACK ' + r.sent.length +
              ' 条，剩余 ' + r.remaining + ' 条');
        } while (flushAgain);
      } catch (e) { console.error('警告：离线队列重发失败：' + e.message); }
      finally { flushing = null; }
    })();
    return flushing;
  }
  if (queue && pollMs > 0) {
    const t = setInterval(() => {
      if (!connected || flushing) return;
      try { if (nextFlushDelayMs(queue) === 0) runFlush(); } catch (e) {}
    }, pollMs);
    t.unref && t.unref();
  }
  client.on('connect', () => {
    connected = true;
    client.subscribe(topic, { qos: 1 }, (err) => {
      if (err) { console.error('错误：订阅失败：' + err.message); return; }
      console.error('[daemon] 已连接并订阅 ' + new Date().toISOString());
      runFlush();
    });
  });
  client.on('close', () => { connected = false; });
  client.on('error', (e) =>
    console.error('警告：broker 连接错误：' + e.message));

  function ackPayload(d) {
    const id = crypto.randomUUID(), ts = new Date().toISOString();
    const inner = JSON.stringify({ from: self, type: 'ack', ack_id: d.id, ts });
    return JSON.stringify({ from: self, id, ts,
      text: encryptText(inner, keysForPeer(keys, d.from), self, d.from, { id, ts }) });
  }
  function readPayload(d) {
    const id = crypto.randomUUID(), ts = new Date().toISOString();
    return JSON.stringify({ from: self, id, ts,
      text: pairwiseReadText({ keys: keysForPeer(keys, d.from), self,
        peer: d.from, readId: d.id, id, ts }) });
  }

  client.on('message', (t, m) => {
    if (m.length > 1024 * 1024) return;
    let d; try { d = JSON.parse(m.toString()); } catch (e) { return; }
    if (d && d.from === self) return;
    if (validateEnvelope(d, { peers, maxAgeMs: maxAgeFromEnv() })) return;
    // Record whether the peer's signed payload carries the inner
    // id/ts binding, so operators know when forcing it is safe.
    try {
      const p = parsePayload(d.text);
      lastPeerBinding = !!(p.mid && p.mts);
    } catch (e) { /* tracker/decrypt below reports it */ }
    if (tracker.handle(d)) return; // ACK/read: consumed, never ACKed
    let plain;
    try {
      plain = decryptText(d.text, keysForPeer(keys, d.from),
        { expectFrom: d.from, expectTo: self,
        expectId: d.id, requireBinding: requireBindingFromEnv(),
        maxAgeMs: innerMaxAgeFromEnv() });
    } catch (e) {
      console.error('解密/验签失败，不回 ACK：' + e.message); return;
    }
    try {
      const inner = JSON.parse(plain);
      if (inner && (inner.type === 'ack' || inner.type === 'read')) return;
    } catch (e) {}
    if (!dedup.check(d.id)) {
      client.publish(topic, ackPayload(d), { qos: 1 });
      if (readEnabled)
        try { client.publish(topic, readPayload(d), { qos: 1 }); } catch (e) {}
      return;
    }
    const ts = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
    const name = `${d.from}-realtime-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`;
    fs.mkdirSync(inbox, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(inbox, name), plain + '\n',
      { mode: 0o600, flag: 'wx' });
    received++;
    console.error('[daemon] 收到消息 ' + name);
    client.publish(topic, ackPayload(d), { qos: 1 });
    if (readEnabled)
      try { client.publish(topic, readPayload(d), { qos: 1 }); }
      catch (e) { console.error('警告：发送已读回执失败：' + e.message); }
  });

  async function doSend(body, to) {
    const target = to || peer;
    if (!peers.includes(target)) throw new Error('unknown peer: ' + target);
    const t0 = Date.now();
    const mid = crypto.randomUUID();
    const text = encryptText(body, keysForPeer(keys, target), self, target,
      { id: mid, ts: new Date().toISOString() });
    let queued = false;
    if (queue) {
      try { enqueueMessage(queue, { id: mid, from: self, to: target, text }); queued = true; }
      catch (e) { console.error('警告：入队失败，直接发送：' + e.message); }
    }
    if (!connected) {
      // Broker down: leave it queued; reconnect flush delivers it.
      return { ok: true, acked: false, queued, id: mid, attempts: 0,
        ms: Date.now() - t0 };
    }
    // Older queued items first (FIFO), one attempt each, then ours
    // with the full retry count -- same policy as send.js. If the
    // head item is in backoff, wait for it instead of returning
    // instantly with our item stuck behind it.
    if (queue && queued) {
      const deadline = Date.now() + flushBudgetMs + 4 * ackTimeoutMs;
      let r;
      for (;;) {
        r = await flushQueue(queue, { publish, waitAck,
          timeoutMs: ackTimeoutMs, budgetMs: flushBudgetMs,
          retriesForItem: (item) => item.id === mid ? 3 : 0 });
        if (r.sent.includes(mid) || r.dropped.includes(mid)) break;
        if (!queue.list().some(i => i.id === mid)) break; // acked elsewhere
        const delay = nextFlushDelayMs(queue);
        if (delay === null || Date.now() + Math.min(delay, 5000) > deadline) break;
        await new Promise(res => setTimeout(res, Math.min(Math.max(delay, 250), 5000)));
        if (!connected) break;
      }
      const acked = r.sent.includes(mid) ||
        !queue.list().some(i => i.id === mid) &&
        !queue.deadLetters().some(i => i.id === mid);
      if (acked) sent++;
      return { ok: true, acked, queued: !acked && !r.dropped.includes(mid),
        id: mid, attempts: acked ? 1 : 4, ms: Date.now() - t0 };
    }
    const r = await sendWithRetry({ id: mid, text, from: self,
      timeoutMs: ackTimeoutMs, publish, waitAck });
    if (r.acked) sent++;
    return { ok: true, acked: r.acked, queued: false, id: mid,
      attempts: r.attempts, ms: Date.now() - t0 };
  }

  const server = net.createServer((sock) => {
    let buf = '';
    sock.on('data', async (chunk) => {
      buf += chunk;
      const i = buf.indexOf('\n');
      if (i < 0) return;
      let req;
      try { req = JSON.parse(buf.slice(0, i)); }
      catch (e) { sock.end(JSON.stringify({ ok: false, error: 'bad json' }) + '\n'); return; }
      const reply = (obj) => { try { sock.end(JSON.stringify(obj) + '\n'); } catch (e) {} };
      try {
        if (req.cmd === 'ping') return reply({ ok: true, connected });
        if (req.cmd === 'status') return reply({ ok: true, connected,
          startedAt, received, sent, lastPeerBinding, peers, peer,
          requireBinding: requireBindingFromEnv(),
          queueRemaining: queue ? queue.size : null });
        if (req.cmd === 'stop') {
          reply({ ok: true });
          setTimeout(() => shutdown(0), 50);
          return;
        }
        if (req.cmd === 'send') {
          if (typeof req.body !== 'string' || req.body.length > 512 * 1024)
            return reply({ ok: false, error: 'body missing/too large' });
          // Serialize sends so FIFO order matches call order.
          const run = sendChain.then(() => doSend(req.body, req.to));
          sendChain = run.catch(() => {});
          return reply(await run);
        }
        return reply({ ok: false, error: 'unknown cmd' });
      } catch (e) { return reply({ ok: false, error: e.message }); }
    });
    sock.on('error', () => {});
  });

  function shutdown(code) {
    try { server.close(); } catch (e) {}
    try { fs.unlinkSync(socketPath); } catch (e) {}
    try { client.end(true); } catch (e) {}
    process.exit(code);
  }
  process.on('SIGTERM', () => shutdown(0));
  process.on('SIGINT', () => shutdown(0));

  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  try { fs.unlinkSync(socketPath); } catch (e) {} // stale socket
  server.listen(socketPath, () => {
    try { fs.chmodSync(socketPath, 0o600); } catch (e) {}
    console.error('[daemon] 监听 ' + socketPath);
  });
  server.on('error', (e) => {
    console.error('错误：daemon socket 失败：' + e.message); process.exit(1);
  });
}

async function cli() {
  const cmd = process.argv[2];
  const socketPath = socketPathFromEnv();
  if (!cmd) return serve();
  if (cmd === 'ping' || cmd === 'status' || cmd === 'stop') {
    try {
      const r = await request(socketPath, { cmd }, 5000);
      console.log(JSON.stringify(r));
      process.exit(r && r.ok ? 0 : 1);
    } catch (e) {
      console.error('daemon 未运行：' + e.message); process.exit(1);
    }
  }
  if (cmd === 'send') {
    const body = fs.readFileSync(0, 'utf8');
    if (process.env.MB_DAEMON === '0') {
      console.error('daemon 已禁用（MB_DAEMON=0）'); process.exit(1);
    }
    if (!(await daemonRunning(socketPath))) {
      if (!process.argv.includes('--autostart')) {
        console.error('daemon 未运行（加 --autostart 自动启动）');
        process.exit(1);
      }
      if (!(await autostart(socketPath))) {
        console.error('daemon 启动失败，见 daemon.log'); process.exit(1);
      }
    }
    const r = await request(socketPath, { cmd: 'send', body });
    if (!r || !r.ok) {
      console.error('错误：daemon 发送失败：' + (r && r.error)); process.exit(1);
    }
    if (process.env.MB_TIMING === '1')
      console.error('[耗时] daemon 发送 ' + r.ms + 'ms');
    if (r.acked) { console.log('acked'); process.exit(0); }
    if (r.queued) { console.log('queued'); process.exit(4); }
    console.log('no-ack'); process.exit(4);
  }
  console.error('用法: node client/daemon.js [ping|status|stop|send [--autostart]]');
  process.exit(1);
}

if (require.main === module) {
  cli().catch((e) => { console.error('错误：' + e.message); process.exit(1); });
}
module.exports = { socketPathFromEnv, request, daemonRunning, autostart };
