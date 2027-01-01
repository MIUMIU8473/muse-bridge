// Daemon IPC tests with an unreachable broker: ping/status, send
// queues write-ahead instead of losing the message, stop exits.
// No real broker/topic/keys: temp keys generated per run.
const fs = require('fs'), os = require('os'), path = require('path');
const crypto = require('crypto');
const { spawn, execFile } = require('child_process');
const assert = require('assert');
const { socketPathFromEnv, request, daemonRunning, autostart,
  supervisorConfigFromEnv, restartDelayMs, supervisorPaths,
  readSupervisorStatus, readSupervisorStateFile, rotateLogFile, codeVersion,
  modulesVersion,
  parseSendArgs, acquireSupervisorLock, IPC_MAX_BYTES,
  IPC_REQUEST_TIMEOUT_MAX_MS, createSendGate,
  createPresenceLedger, createMainSubackGuard, subackRefused, createSendChain,
  VISIBILITY_GATE_BYTES, createHealthPollGuard, publishWithTimeout,
  SHUTDOWN_PUBLISH_TIMEOUT_MS, IPC_MAX_CONNECTIONS,
  IPC_FIRST_LINE_TIMEOUT_MS, createIpcConnectionLimiter,
  armFirstLineTimeout, createIpcDecoder,
  releaseSupervisorLock, acquireDaemonLock,
  clearStaleSocket, unlinkOwnSocket,
  releaseDaemonLock, procStartTicks,
  parseLockHolder } = require('./daemon');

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

  check('send gate: pending/byte bounds, release re-admits', () => {
    assert.strictEqual(IPC_MAX_BYTES, 4 * 1024 * 1024);
    const g = createSendGate(2, 10);
    const a = g.tryEnter(6), b = g.tryEnter(4);
    assert.ok(a && b);
    assert.strictEqual(g.tryEnter(1), null); // pending full
    a(); a(); // double release is a no-op
    assert.deepStrictEqual(g.snapshot().pending, 1);
    assert.strictEqual(g.tryEnter(7), null); // byte bound first
    assert.ok(g.tryEnter(6));
  });

  check('send gate direct construction guards (G8)', () => {
    // Illegal bounds fall back to defaults; huge finite bounds clamp.
    for (const bad of [NaN, Infinity, 0, -1, 1.5, '2', null, undefined]) {
      const g = createSendGate(bad, bad);
      assert.strictEqual(g.snapshot().maxPending, 100);
      assert.strictEqual(g.snapshot().maxBytes, 16 * 1024 * 1024);
    }
    const clamped = createSendGate(1e9, 1e12);
    assert.strictEqual(clamped.snapshot().maxPending, 10000);
    assert.strictEqual(clamped.snapshot().maxBytes, 256 * 1024 * 1024);
    // Illegal n: refused, nothing recorded, byte bound still works after.
    const g = createSendGate(2, 10);
    for (const bad of [NaN, -1, 1.5, '6', {}, undefined, Infinity]) {
      assert.strictEqual(g.tryEnter(bad), null);
      assert.deepStrictEqual(g.snapshot(),
        { pending: 0, bytes: 0, maxPending: 2, maxBytes: 10 });
    }
    const a = g.tryEnter(6);
    assert.ok(a);
    assert.strictEqual(g.tryEnter(5), null, 'byte bound intact after bad n');
    const zero = g.tryEnter(0);
    assert.ok(zero, 'tryEnter(0) is legal');
    a(); a(); // double release does not double-credit
    assert.deepStrictEqual(g.snapshot(),
      { pending: 1, bytes: 0, maxPending: 2, maxBytes: 10 });
    zero();
    assert.deepStrictEqual(g.snapshot(),
      { pending: 0, bytes: 0, maxPending: 2, maxBytes: 10 });
  });

  // G50 unit regressions (async helpers; counted like check()).
  {
    // 1) Health poll guard: serialized + generation-stamped.
    const guard = createHealthPollGuard();
    const g1 = guard.nextGen();
    let releasePoll, staleSeen = null;
    const first = guard.run(g1, async (isCurrent) => {
      await new Promise(r => { releasePoll = r; });
      staleSeen = isCurrent();
    });
    assert.strictEqual(await guard.run(g1, async () => {
      throw new Error('overlapping poll must be skipped');
    }), false, 'second poll while one in flight is skipped');
    guard.invalidate(); // child exited mid-poll
    releasePoll();
    assert.strictEqual(await first, true);
    assert.strictEqual(staleSeen, false,
      'poll of a dead generation sees itself stale');
    assert.strictEqual(await guard.run(g1, async () => {}), false,
      'stale generation never runs again');
    const g2 = guard.nextGen();
    let killed = false;
    await guard.run(g2, async (isCurrent) => {
      guard.nextGen(); // replaced before the kill decision
      if (isCurrent()) killed = true; // kill-site re-check shape
    });
    assert.strictEqual(killed, false,
      'generation re-check before kill blocks the new child');
    const g3 = guard.nextGen();
    let ranCurrent = false;
    assert.strictEqual(await guard.run(g3, async (isCurrent) => {
      ranCurrent = isCurrent();
    }), true);
    assert.strictEqual(ranCurrent, true);
    passed++; console.log('ok - G50 supervisor poll serialized + generation');

    // 2) SUBACK refusal口径 shared by main + presence topics.
    assert.strictEqual(subackRefused([{ qos: 128 }]), true);
    assert.strictEqual(subackRefused([{ qos: 1 }]), false);
    assert.strictEqual(subackRefused([{ qos: 0 }]), false);
    for (const bad of [null, undefined, [], [{}], 'x', 42])
      assert.strictEqual(subackRefused(bad), false, String(bad));
    const hostile = [];
    Object.defineProperty(hostile, '0',
      { get() { throw new Error('boom'); } });
    assert.strictEqual(subackRefused(hostile), false);
    const daemonSrc = fs.readFileSync(
      path.join(__dirname, 'daemon.js'), 'utf8');
    assert.ok((daemonSrc.match(/subackRefused\(granted\)/g) || [])
      .length >= 2, 'main + presence both check granted 128');
    passed++; console.log('ok - G50 subackRefused granted-qos-128口径');

    // 3) Send chain: FIFO serialization, gate charge, reply waits.
    assert.ok(VISIBILITY_GATE_BYTES > 0 &&
      VISIBILITY_GATE_BYTES <= 1024, 'visibility gate charge is small');
    const gate = createSendGate(2, 1000);
    const chain = createSendChain(gate);
    const order = [];
    let releaseFirst;
    const a = chain.enqueue(10, async () => {
      order.push('send-start');
      await new Promise(r => { releaseFirst = r; });
      order.push('send-done');
      return 'a';
    });
    const b = chain.enqueue(VISIBILITY_GATE_BYTES, async () => {
      order.push('visibility');
      return 'b';
    });
    assert.ok(a && b);
    assert.strictEqual(chain.enqueue(1, async () => {}), null,
      'gate full: visibility/send refused, nothing queued');
    assert.deepStrictEqual(gate.snapshot(),
      { pending: 2, bytes: 10 + VISIBILITY_GATE_BYTES,
        maxPending: 2, maxBytes: 1000 });
    let bSettled = false;
    b.run.then(() => { bSettled = true; });
    await new Promise(r => setTimeout(r, 30));
    assert.deepStrictEqual(order, ['send-start'],
      'visibility does not overtake the queued send');
    assert.strictEqual(bSettled, false, 'reply waits for chain completion');
    releaseFirst();
    assert.strictEqual(await a.run, 'a'); a.release();
    assert.strictEqual(await b.run, 'b'); b.release();
    assert.deepStrictEqual(order, ['send-start', 'send-done', 'visibility']);
    assert.deepStrictEqual(gate.snapshot().pending, 0);
    // A rejected link does not poison the chain.
    const bad = chain.enqueue(1, async () => { throw new Error('x'); });
    await assert.rejects(bad.run); bad.release();
    const after = chain.enqueue(1, async () => 'after');
    assert.strictEqual(await after.run, 'after'); after.release();
    assert.throws(() => createSendChain(null), TypeError);
    assert.throws(() => chain.enqueue(1, null), TypeError);
    passed++; console.log('ok - G50 visibility in send chain + gate');

    // A reconnect during a send and a send during a reconnect must
    // serialize before either side looks at the on-disk queue.
    const busy = createSendChain(createSendGate(1, 1000));
    const events = [];
    let finishSend, finishFlush;
    const send = busy.enqueue(100, () => new Promise(resolve => {
      events.push('send');
      finishSend = resolve;
    }));
    const flush = busy.enqueueFlush(() => new Promise(resolve => {
      events.push('flush');
      finishFlush = resolve;
    }));
    assert.strictEqual(busy.enqueueFlush(() => assert.fail('duplicate')), flush);
    assert.strictEqual(busy.flushing, true);
    await Promise.resolve();
    assert.deepStrictEqual(events, ['send']);
    finishSend();
    await send.run;
    send.release();
    const second = busy.enqueue(1, () => events.push('next'));
    await Promise.resolve();
    assert.deepStrictEqual(events, ['send', 'flush']);
    finishFlush();
    await second.run;
    second.release();
    assert.deepStrictEqual(events, ['send', 'flush', 'next']);
    assert.strictEqual(busy.flushing, false);
    await assert.rejects(busy.enqueueFlush(() => { throw new Error('busy'); }));
    assert.strictEqual(await busy.enqueueFlush(() => 'recovered'), 'recovered');
    passed++; console.log('ok - background flush serializes with IPC sends and coalesces');

    // 4) Shutdown publish wait: callback fast path, 1s timeout cap.
    assert.strictEqual(SHUTDOWN_PUBLISH_TIMEOUT_MS, 1000);
    assert.strictEqual(await publishWithTimeout(cb => cb()), 'callback');
    let doubleCb;
    const doubleP = publishWithTimeout(cb => { doubleCb = cb; }, 50);
    doubleCb(); doubleCb();
    assert.strictEqual(await doubleP, 'callback');
    const t0 = Date.now();
    assert.strictEqual(
      await publishWithTimeout(() => {}, 40), 'timeout');
    assert.ok(Date.now() - t0 >= 35, 'timeout actually waited');
    await assert.rejects(publishWithTimeout(() => {
      throw new Error('publish boom');
    }), /publish boom/);
    await assert.rejects(publishWithTimeout(null), TypeError);
    passed++; console.log('ok - G50 shutdown publish callback-or-timeout');

    // 5) IPC limiter + first-line deadline.
    assert.strictEqual(IPC_MAX_CONNECTIONS, 64);
    assert.ok(IPC_FIRST_LINE_TIMEOUT_MS >= 10000,
      'first-line deadline leaves a slow client margin');
    const limiter = createIpcConnectionLimiter(2);
    const r1 = limiter.tryAcquire(), r2 = limiter.tryAcquire();
    assert.ok(r1 && r2);
    assert.strictEqual(limiter.tryAcquire(), null, 'excess refused');
    r1(); r1(); // double release does not over-credit
    assert.deepStrictEqual(limiter.snapshot(), { active: 1, max: 2 });
    assert.ok(limiter.tryAcquire());
    assert.strictEqual(createIpcConnectionLimiter(NaN).snapshot().max, 64);
    let destroyed = 0;
    const fakeSock = { destroy() { destroyed++; } };
    armFirstLineTimeout(fakeSock, 20);
    await new Promise(r => setTimeout(r, 60));
    assert.strictEqual(destroyed, 1, 'idle first line destroyed alone');
    const clear = armFirstLineTimeout(fakeSock, 20);
    clear(); // first line landed: deadline disarmed
    await new Promise(r => setTimeout(r, 60));
    assert.strictEqual(destroyed, 1, 'completed first line never cut');
    const clearBad = armFirstLineTimeout(fakeSock, NaN);
    await new Promise(r => setTimeout(r, 30));
    assert.strictEqual(destroyed, 1, 'bad timeout falls back, not instant');
    clearBad();
    passed++; console.log('ok - G50 IPC maxConnections + first-line timeout');
  }

  // G55 IPC decoder + request settlement (async; counted like check()).
  {
    // Decoder: multi-byte sequences split at every byte boundary
    // decode whole; a residual incomplete sequence is reported,
    // a clean end is not.
    const text = '中文跨chunk喇叭花';
    const bytes = Buffer.from(text, 'utf8');
    const dec = createIpcDecoder();
    let joined = '';
    for (const b of bytes) joined += dec.write(Buffer.from([b]));
    assert.strictEqual(joined, text);
    assert.strictEqual(dec.residual(), '');
    const dec2 = createIpcDecoder();
    assert.strictEqual(dec2.write(bytes.subarray(0, 2)), '');
    assert.notStrictEqual(dec2.residual(), '',
      'incomplete sequence is a residual, not silently dropped');
    assert.strictEqual(dec2.residual(), '', 'residual reads once');
    // Both ends use the shared decoder; no raw chunk concat left.
    const daemonSrc = fs.readFileSync(
      path.join(__dirname, 'daemon.js'), 'utf8');
    assert.ok((daemonSrc.match(/createIpcDecoder\(\)/g) || [])
      .length >= 3, 'decoder defined + client end + server end');
    assert.ok(!/buf \+= chunk;/.test(daemonSrc),
      'no buf += chunk at either IPC end');
    passed++; console.log('ok - G55 IPC StringDecoder both ends');

    // request(): split multi-byte response resolves exact; half
    // line / residual utf-8 / immediate close reject at once
    // with fixed wording, never hanging to the request timeout.
    const net = require('net');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-g55-ipc-'));
    const sockPath = path.join(dir, 'fake.sock');
    let mode = 'split';
    const server = net.createServer((sock) => {
      sock.on('error', () => {});
      sock.on('data', async () => {
        if (mode === 'split') {
          const line = Buffer.from(
            JSON.stringify({ ok: true, text }) + '\n', 'utf8');
          const cut = line.indexOf(0xe4) + 1; // inside 中
          sock.write(line.subarray(0, cut));
          await new Promise(r => setTimeout(r, 50));
          sock.end(line.subarray(cut));
        } else if (mode === 'half') {
          sock.end('{"ok":tr');
        } else if (mode === 'residual') {
          sock.end(Buffer.concat([
            Buffer.from('{"ok":true,"text":"'),
            bytes.subarray(0, 2)]));
        } else if (mode === 'close') {
          sock.destroy();
        } else if (mode === 'extra') {
          sock.end(JSON.stringify({ ok: true }) + '\n{"garbage"');
        }
      });
    });
    await new Promise(r => server.listen(sockPath, r));
    try {
      const split = await request(sockPath, { cmd: 'ping' }, 30000);
      assert.strictEqual(split.ok, true);
      assert.strictEqual(split.text, text,
        'split multi-byte response decodes exact');
      for (const [m, message] of [
          ['half', 'daemon closed before response'],
          ['residual', 'daemon response incomplete utf-8'],
          ['close', 'daemon closed before response']]) {
        mode = m;
        const t0 = Date.now();
        await assert.rejects(request(sockPath, { cmd: 'ping' }, 30000),
          (e) => e.message === message);
        assert.ok(Date.now() - t0 < 5000,
          m + ' rejects at close, not at timeout');
      }
      mode = 'extra';
      assert.strictEqual(
        (await request(sockPath, { cmd: 'ping' }, 30000)).ok, true,
        'complete line settles once, trailing bytes ignored');
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
    passed++; console.log('ok - G55 request close/end settles once, no hang');
  }

  check('CLI send args: --group/--rotate parsed, unknown rejected', () => {
    assert.deepStrictEqual(parseSendArgs([]),
      { autostart: false, group: false, rotate: null, to: null, room: null });
    assert.deepStrictEqual(parseSendArgs(['--to', 'mua']),
      { autostart: false, group: false, rotate: null, to: 'mua', room: null });
    assert.throws(() => parseSendArgs(['--to']), /--to/);
    assert.throws(() => parseSendArgs(['--to', 'a b']), /--to/);
    assert.throws(() => parseSendArgs(['--to', 'mua', '--to', 'miumiu']));
    assert.deepStrictEqual(parseSendArgs(['--autostart', '--group']),
      { autostart: true, group: true, rotate: null, to: null, room: null });
    assert.deepStrictEqual(parseSendArgs(['--rotate', 'periodic']),
      { autostart: false, group: true, rotate: 'periodic', to: null, room: null });
    assert.throws(() => parseSendArgs(['--bogus=pasted-secret']),
      (e) => e instanceof TypeError &&
        !e.message.includes('bogus') &&
        !e.message.includes('pasted-secret'));
    assert.throws(() => parseSendArgs(['--rotate']), /--rotate/);
    assert.throws(() => parseSendArgs(['--rotate', 'bogus']), /--rotate/);
    assert.deepStrictEqual(parseSendArgs(['--room', 'muc-chat-1']),
      { autostart: false, group: true, rotate: null, to: null,
        room: 'muc-chat-1' });
    assert.throws(() => parseSendArgs(['--room']), /--room/);
    assert.throws(() => parseSendArgs(['--room', 'a b']), /--room/);
    assert.throws(() => parseSendArgs(
      ['--to', 'mua', '--room', 'muc-3']), /不能同时/);
  });

  // Extra positional args must fail naming the extra token + full
  // usage (incl. presence/visibility), before any action: supervise
  // must not start a supervisor/serve process, stop must not reach
  // a daemon. run() resolving at all proves supervise exited.
  const extraDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-daemon-extra-'));
  const extraEnv = { ...process.env,
    MB_DAEMON_SOCKET: path.join(extraDir, 'daemon.sock'),
    MB_SUPERVISOR_STATE: path.join(extraDir, 'daemon-supervisor.json') };
  const extraRuns = {};
  for (const [name, args] of Object.entries({
    ping: ['ping', 'bogus-extra'],
    status: ['status', 'bogus-extra'],
    stop: ['stop', 'bogus-extra'],
    supervise: ['supervise', 'bogus-extra'],
    presence: ['presence', 'ready', 'reason', 'bogus-extra'],
    visibility: ['visibility', 'status', 'peer', 'bogus-extra'],
    unknown: ['bogus-cmd'],
  })) extraRuns[name] = await run(args, extraEnv);
  check('CLI extra args: fail by count + full usage, supervise starts nothing', () => {
    for (const name of ['ping', 'status', 'stop', 'supervise',
      'presence', 'visibility']) {
      const r = extraRuns[name];
      assert.strictEqual(r.code, 1, name + ': ' + r.stdout + r.stderr);
      assert.ok(r.stderr.includes('多余参数 1 个') &&
        !r.stderr.includes('bogus-extra'),
        name + ': ' + r.stderr);
      assert.ok(r.stderr.includes('presence ready|working|blocked'),
        name + ': ' + r.stderr);
      assert.ok(r.stderr.includes('visibility on|off|status'),
        name + ': ' + r.stderr);
    }
    assert.strictEqual(extraRuns.unknown.code, 1);
    assert.ok(extraRuns.unknown.stderr.includes('presence ready|working|blocked'));
    assert.ok(extraRuns.unknown.stderr.includes('visibility on|off|status'));
    // No supervisor/serve was started by the rejected supervise:
    // neither its state file nor a daemon socket appeared.
    assert.ok(!fs.existsSync(extraEnv.MB_SUPERVISOR_STATE));
    assert.ok(!fs.existsSync(extraEnv.MB_DAEMON_SOCKET));
    fs.rmSync(extraDir, { recursive: true, force: true });
  });

  check('supervisor lock: close failure keeps lock, write failure cleans', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-lock-'));
    try {
      const lock = path.join(dir, 'daemon-supervisor.lock');
      const realClose = fs.closeSync;
      fs.closeSync = (fd) => { realClose(fd);
        throw Object.assign(new Error('simulated close failure'),
          { code: 'EIO' }); };
      try { assert.strictEqual(acquireSupervisorLock(lock), true); }
      finally { fs.closeSync = realClose; }
      assert.match(fs.readFileSync(lock, 'utf8'),
        new RegExp('^' + process.pid + '(:\\d+)?$'));
      releaseSupervisorLock(lock);
      assert.ok(!fs.existsSync(lock));
      const realWrite = fs.writeSync;
      fs.writeSync = () => { throw Object.assign(
        new Error('simulated write failure'), { code: 'EIO' }); };
      try {
        assert.throws(() => acquireSupervisorLock(lock),
          /simulated write failure/);
      } finally { fs.writeSync = realWrite; }
      assert.ok(!fs.existsSync(lock), 'no pid-less lock left');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  check('G55 supervisor lock pid write: short writes loop, failure cleans', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-short-'));
    const lock = path.join(dir, 'daemon-supervisor.lock');
    const realWrite = fs.writeSync;
    try {
      // Short write then the rest: loop completes the whole pid.
      let calls = 0;
      fs.writeSync = (fd, buf, offset, length) => {
        calls++;
        return realWrite(fd, buf, offset, Math.min(1, length));
      };
      try { assert.strictEqual(acquireSupervisorLock(lock), true); }
      finally { fs.writeSync = realWrite; }
      assert.match(fs.readFileSync(lock, 'utf8'),
        new RegExp('^' + process.pid + '(:\\d+)?$'),
        'no truncated pid after short writes');
      assert.ok(calls >= Math.min(2, String(process.pid).length),
        'write looped: ' + calls);
      releaseSupervisorLock(lock);
      assert.ok(!fs.existsSync(lock));
      // Zero write: fixed failure, no truncated pid left behind.
      fs.writeSync = () => 0;
      try {
        assert.throws(() => acquireSupervisorLock(lock),
          /supervisor lock pid write incomplete/);
      } finally { fs.writeSync = realWrite; }
      assert.ok(!fs.existsSync(lock), 'zero write leaves no lock');
      // Over-long return is not trusted either.
      fs.writeSync = (fd, buf, offset, length) => length + 1;
      try {
        assert.throws(() => acquireSupervisorLock(lock),
          /supervisor lock pid write incomplete/);
      } finally { fs.writeSync = realWrite; }
      assert.ok(!fs.existsSync(lock), 'over-long write leaves no lock');
      // Short write then a real error: original error, lock cleaned
      // whole (the partial pid must not survive as a holder).
      let first = true;
      fs.writeSync = (fd, buf, offset, length) => {
        if (first) { first = false; return realWrite(fd, buf, offset, 1); }
        throw Object.assign(new Error('simulated write failure'),
          { code: 'EIO' });
      };
      try {
        assert.throws(() => acquireSupervisorLock(lock),
          /simulated write failure/);
      } finally { fs.writeSync = realWrite; }
      assert.ok(!fs.existsSync(lock), 'partial pid cleaned on failure');
    } finally {
      fs.writeSync = realWrite;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  check('supervisor lock unlink failure warns path+code, ENOENT silent', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-unlink-'));
    const lock = path.join(dir, 'daemon-supervisor.lock');
    const lines = [], realErr = console.error, realUnlink = fs.unlinkSync;
    console.error = (m) => lines.push(String(m));
    try {
      // Release: non-ENOENT warns, never throws.
      fs.writeFileSync(lock, String(process.pid));
      fs.unlinkSync = () => { throw Object.assign(
        new Error('operation not permitted'), { code: 'EPERM' }); };
      releaseSupervisorLock(lock);
      assert.strictEqual(lines.length, 1);
      assert.ok(lines[0].includes(lock) && lines[0].includes('EPERM'),
        lines[0]);
      // Release: ENOENT is already-gone, silent.
      fs.unlinkSync = () => { throw Object.assign(
        new Error('no such file'), { code: 'ENOENT' }); };
      releaseSupervisorLock(lock);
      assert.strictEqual(lines.length, 1);
      // Stale reclaim: dead holder, unlink EPERM warns, bounded false.
      fs.writeFileSync(lock, '999999');
      fs.unlinkSync = () => { throw Object.assign(
        new Error('operation not permitted'), { code: 'EPERM' }); };
      assert.strictEqual(acquireSupervisorLock(lock), false);
      assert.ok(lines.length >= 2 && lines[1].includes('EPERM'), lines);
      // Write failure cleanup: warn, original write error still throws.
      const before = lines.length, realWrite = fs.writeSync;
      realUnlink(lock);
      fs.writeSync = () => { throw Object.assign(
        new Error('simulated write failure'), { code: 'EIO' }); };
      try {
        assert.throws(() => acquireSupervisorLock(lock),
          /simulated write failure/);
      } finally { fs.writeSync = realWrite; }
      assert.strictEqual(lines.length, before + 1);
      assert.ok(lines[before].includes(lock) &&
        lines[before].includes('EPERM'), lines[before]);
    } finally {
      console.error = realErr; fs.unlinkSync = realUnlink;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  check('supervisor lock unreadable/NaN holder: 30s age gate', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-age-'));
    const lock = path.join(dir, 'daemon-supervisor.lock');
    const lines = [], realErr = console.error;
    const realRead = fs.readFileSync, realStat = fs.statSync;
    console.error = (m) => lines.push(String(m));
    const old = new Date(Date.now() - 60000);
    try {
      // Fresh pid-less (NaN) lock: may be mid-write, never reclaim.
      fs.writeFileSync(lock, '');
      assert.strictEqual(acquireSupervisorLock(lock), false);
      assert.ok(fs.existsSync(lock));
      assert.ok(lines.at(-1).includes(lock), lines);
      // Stale NaN lock: crash residue, reclaim and acquire.
      fs.utimesSync(lock, old, old);
      assert.strictEqual(acquireSupervisorLock(lock), true);
      assert.match(fs.readFileSync(lock, 'utf8'),
        new RegExp('^' + process.pid + '(:\\d+)?$'));
      releaseSupervisorLock(lock);
      assert.ok(!fs.existsSync(lock));
      // Fresh read error: held, not reclaimed.
      fs.writeFileSync(lock, '12345');
      fs.readFileSync = (f, ...a) => {
        if (f === lock) throw Object.assign(
          new Error('permission denied'), { code: 'EACCES' });
        return realRead(f, ...a);
      };
      assert.strictEqual(acquireSupervisorLock(lock), false);
      assert.ok(fs.existsSync(lock));
      assert.ok(lines.at(-1).includes('EACCES'), lines);
      // Stale read error: reclaim, so EACCES cannot wedge forever.
      fs.utimesSync(lock, old, old);
      assert.strictEqual(acquireSupervisorLock(lock), true);
      fs.readFileSync = realRead;
      releaseSupervisorLock(lock);
      assert.ok(!fs.existsSync(lock));
      // Stat failure: age unknowable, treat as fresh/held.
      fs.writeFileSync(lock, '');
      fs.statSync = (f, ...a) => {
        if (f === lock) throw Object.assign(
          new Error('operation not permitted'), { code: 'EPERM' });
        return realStat(f, ...a);
      };
      assert.strictEqual(acquireSupervisorLock(lock), false);
      assert.ok(fs.existsSync(lock));
      assert.ok(lines.at(-1).includes('EPERM'), lines);
      fs.statSync = realStat;
      // Release read error warns path+code; ENOENT stays silent.
      fs.readFileSync = (f, ...a) => {
        if (f === lock) throw Object.assign(
          new Error('permission denied'), { code: 'EACCES' });
        return realRead(f, ...a);
      };
      const before = lines.length;
      releaseSupervisorLock(lock);
      assert.strictEqual(lines.length, before + 1);
      assert.ok(lines.at(-1).includes(lock) &&
        lines.at(-1).includes('EACCES'), lines);
      fs.readFileSync = (f, ...a) => {
        if (f === lock) throw Object.assign(
          new Error('no such file'), { code: 'ENOENT' });
        return realRead(f, ...a);
      };
      releaseSupervisorLock(lock);
      assert.strictEqual(lines.length, before + 1);
    } finally {
      console.error = realErr; fs.readFileSync = realRead;
      fs.statSync = realStat;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  check('supervisor lock reused pid: start-ticks discrimination', () => {
    // 2026-12-28 00:33 class: stale lock pid reused by a same-name
    // daemon.js supervise (another state dir) must be reclaimed;
    // the genuine holder (matching ticks) must be respected.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-reused-'));
    const lock = path.join(dir, 'daemon-supervisor.lock');
    fs.writeFileSync(path.join(dir, 'daemon.js'),
      'setTimeout(() => {}, 30000);\n');
    const fake = spawn(process.execPath,
      [path.join(dir, 'daemon.js'), 'supervise'],
      { stdio: 'ignore' });
    try {
      const ticks = procStartTicks(fake.pid);
      if (!ticks) { // no /proc: legacy behaviour, nothing to prove
        console.log('ok - reused-pid check skipped (no /proc)');
        return;
      }
      // Genuine holder: pid + its real start ticks.
      fs.writeFileSync(lock, fake.pid + ':' + ticks);
      assert.strictEqual(acquireSupervisorLock(lock), false,
        'live holder with matching ticks respected');
      // Reused pid: same number, ticks of the dead original holder.
      fs.writeFileSync(lock, fake.pid + ':1');
      assert.strictEqual(acquireSupervisorLock(lock), true,
        'reused pid reclaimed despite same-name cmdline');
      assert.strictEqual(parseLockHolder(
        fs.readFileSync(lock, 'utf8')).pid, process.pid);
      releaseSupervisorLock(lock);
      assert.ok(!fs.existsSync(lock));
      // Legacy pid-only lock with live same-name holder: respected
      // (cannot prove reuse without ticks).
      fs.writeFileSync(lock, String(fake.pid));
      assert.strictEqual(acquireSupervisorLock(lock), false,
        'legacy pid-only live holder respected');
    } finally {
      fake.kill();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  check('socket path env override', () => {
    assert.strictEqual(socketPathFromEnv({ MB_DAEMON_SOCKET: '/tmp/x.sock' }),
      '/tmp/x.sock');
    assert.ok(socketPathFromEnv({ MB_KEYS_DIR: '/tmp/a/keys' })
      .endsWith(path.join('a', 'daemon.sock')));
  });

  // PR-D stale-socket race: a successor binding between the
  // liveness ping and the unlink must never lose its socket.
  {
    const enoent = () => { const e = new Error('no'); e.code = 'ENOENT'; return e; };
    // Absent: nothing to clear, ping not even needed.
    assert.strictEqual(await clearStaleSocket('/tmp/x.sock', {
      statSync: () => { throw enoent(); },
      ping: async () => { throw new Error('must not ping'); },
      unlinkSync: () => { throw new Error('must not unlink'); },
    }), 'absent');
    // Successor answers the re-ping: alive, no unlink.
    let unlinks = 0;
    assert.strictEqual(await clearStaleSocket('/tmp/x.sock', {
      statSync: () => ({ dev: 1, ino: 2 }),
      ping: async () => true,
      unlinkSync: () => { unlinks++; },
    }), 'alive');
    assert.strictEqual(unlinks, 0);
    // Ino changed across the ping (successor bound meanwhile,
    // ping raced its listen): changed, no unlink.
    const inos = [2, 3];
    assert.strictEqual(await clearStaleSocket('/tmp/x.sock', {
      statSync: () => ({ dev: 1, ino: inos.shift() }),
      ping: async () => false,
      unlinkSync: () => { unlinks++; },
    }), 'changed');
    assert.strictEqual(unlinks, 0);
    // Vanished across the ping: absent, path free to bind.
    let calls = 0;
    assert.strictEqual(await clearStaleSocket('/tmp/x.sock', {
      statSync: () => { if (++calls === 1) return { dev: 1, ino: 2 }; throw enoent(); },
      ping: async () => false,
      unlinkSync: () => { unlinks++; },
    }), 'absent');
    assert.strictEqual(unlinks, 0);
    // Genuinely stale: same ino, silent ping -> cleared once.
    assert.strictEqual(await clearStaleSocket('/tmp/x.sock', {
      statSync: () => ({ dev: 1, ino: 2 }),
      ping: async () => false,
      unlinkSync: () => { unlinks++; },
    }), 'cleared');
    assert.strictEqual(unlinks, 1);
    passed++;
    console.log('ok - clearStaleSocket race: alive/changed never unlinked');
  }
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sock-own-'));
    try {
      const sock = path.join(dir, 'daemon.sock');
      // No identity: never listened, file untouched.
      fs.writeFileSync(sock, 'successor');
      assert.strictEqual(unlinkOwnSocket(sock, null), 'not-ours');
      assert.strictEqual(fs.readFileSync(sock, 'utf8'), 'successor');
      // Mismatch ino: renamed back intact, content preserved.
      const other = path.join(dir, 'other');
      fs.writeFileSync(other, 'mine');
      const mine = fs.statSync(other);
      assert.strictEqual(
        unlinkOwnSocket(sock, { dev: mine.dev, ino: mine.ino }), 'restored');
      assert.strictEqual(fs.readFileSync(sock, 'utf8'), 'successor');
      // Match: unlinked, no quarantine left behind.
      const st = fs.statSync(sock);
      assert.strictEqual(
        unlinkOwnSocket(sock, { dev: st.dev, ino: st.ino }), 'unlinked');
      assert.ok(!fs.existsSync(sock));
      assert.deepStrictEqual(
        fs.readdirSync(dir).filter(f => f.includes('.stale-')), []);
      // Already gone: absent.
      assert.strictEqual(
        unlinkOwnSocket(sock, { dev: st.dev, ino: st.ino }), 'absent');
      passed++;
      console.log('ok - unlinkOwnSocket rename isolation: mismatch restored');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }

  check('readSupervisorStateFile: ENOENT silent, corrupt warns path-only, throttled, resets', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-state-'));
    const file = path.join(dir, 'daemon-supervisor.json');
    const logs = [];
    const log = (m) => logs.push(m);
    // Missing file is first-run normal: null, no log, no throw.
    assert.strictEqual(readSupervisorStateFile(file, 'test', log), null);
    assert.deepStrictEqual(logs, []);
    // Corrupt: warn once per call site with path, never the content.
    fs.writeFileSync(file, 'SECRET-CONTENT{');
    assert.strictEqual(readSupervisorStateFile(file, 'test', log), null);
    assert.strictEqual(readSupervisorStateFile(file, 'test', log), null);
    assert.strictEqual(logs.length, 1);
    assert.ok(logs[0].includes(file) && logs[0].includes('test'), logs[0]);
    assert.ok(!logs[0].includes('SECRET-CONTENT'), logs[0]);
    // A different call site warns for itself once.
    assert.strictEqual(readSupervisorStateFile(file, 'other', log), null);
    assert.strictEqual(logs.length, 2);
    // Clean load returns the state and re-arms the warning.
    fs.writeFileSync(file, JSON.stringify({ totalRestarts: 3 }));
    assert.strictEqual(
      readSupervisorStateFile(file, 'test', log).totalRestarts, 3);
    fs.writeFileSync(file, 'SECRET-CONTENT{');
    assert.strictEqual(readSupervisorStateFile(file, 'test', log), null);
    assert.strictEqual(logs.length, 3);
    // Parseable but unrecognized shape (array/scalar) is corrupt too.
    fs.writeFileSync(file, '[1,2]');
    assert.strictEqual(readSupervisorStateFile(file, 'shape', log), null);
    assert.strictEqual(logs.length, 4);
    assert.ok(logs[3].includes('unknown') &&
      !logs[3].includes('InvalidShape'), logs[3]); // G44 custom name -> unknown
    // Unreadable (a directory): warn with error class, still null.
    assert.strictEqual(readSupervisorStateFile(dir, 'dir', log), null);
    assert.strictEqual(logs.length, 5);
    assert.ok(logs[4].includes(dir), logs[4]);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-daemon-test-'));
  const keysDir = path.join(root, 'keys');
  fs.mkdirSync(keysDir, { recursive: true });
  genKeys(keysDir, 'mua');
  fs.writeFileSync(path.join(keysDir, 'miumiu-public-keys.json'),
    JSON.stringify(genKeys(root, 'peer')));
  fs.writeFileSync(path.join(keysDir, 'owner-public-keys.json'),
    JSON.stringify(genKeys(root, 'owner')));
  const env = { ...process.env,
    MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
    MB_KEYS_DIR: keysDir, MB_INBOX: path.join(root, 'inbox'),
    MB_BROKER: 'wss://127.0.0.1:9/mqtt', HTTPS_PROXY: '',
    https_proxy: '', NODE_USE_ENV_PROXY: '',
    MB_PROXY_ENV: path.join(root, 'proxy.env'),
    MB_DAEMON_SOCKET: path.join(root, 'daemon.sock'),
    // Audit file pointing at a directory: record() throws, so the
    // visibility-change audit failure must surface in daemon stderr
    // (regression: it used to be swallowed by catch(e){}).
    MB_AUDIT_FILE: root,
    MB_VISIBILITY_FILE: path.join(root, 'visibility.json'),
    // Corrupt supervisor state: the health-seed read must warn
    // (path only) and seed 0, never block daemon startup.
    MB_SUPERVISOR_STATE: path.join(root, 'daemon-supervisor.json'),
    MB_BROKER_RECONNECT_UNIT_MS: '50' };
  delete env.MB_ROOM;
  fs.writeFileSync(env.MB_SUPERVISOR_STATE, 'HEALTH-SEED-SECRET{');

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
    // Single-instance acceptance (keep-alive 2026-12-23): a second
    // daemon on the same socket refuses (exit 0, no restart loop),
    // and the first daemon's socket/ping survive its exit.
    {
      const sockBefore = fs.statSync(env.MB_DAEMON_SOCKET);
      const second = await run([], env);
      assert.strictEqual(second.code, 0, second.stderr);
      assert.ok(second.stderr.includes('单实例锁'), second.stderr);
      const sockAfter = fs.statSync(env.MB_DAEMON_SOCKET);
      assert.strictEqual(sockAfter.ino, sockBefore.ino,
        'second daemon exit must not unlink first socket');
      assert.strictEqual(await daemonRunning(env.MB_DAEMON_SOCKET),
        true, 'first daemon still answers after second refused');
      assert.match(
        fs.readFileSync(env.MB_DAEMON_SOCKET + '.lock', 'utf8'),
        new RegExp('^' + daemon.pid + '(:\\d+)?$'),
        'lock holder is the first daemon');
      passed++;
      console.log('ok - daemon single-instance: second refuses, ' +
        'first socket intact');
    }
    for (let i = 0; i < 30 &&
      !daemonErr.includes('health 种子'); i++)
      await new Promise(r => setTimeout(r, 100));
    check('corrupt supervisor state: health seed warns path-only, daemon still up', () => {
      assert.ok(daemonErr.includes('supervisor 状态文件损坏/不可读' +
        '（health 种子，SyntaxError）(' + env.MB_SUPERVISOR_STATE + ')'),
        daemonErr);
      assert.ok(!daemonErr.includes('HEALTH-SEED-SECRET'), daemonErr);
    });
    const status = await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
    check('status shape + split health (broker down)', () => {
      assert.strictEqual(status.ok, true);
      assert.strictEqual(status.connected, false); // broker unreachable
      assert.strictEqual(status.lastPeerBinding, null);
      assert.strictEqual(status.queueRemaining, 0);
      const h = status.health;
      assert.strictEqual(h.brokerConnected, false);
      assert.strictEqual(h.subscribed, false);
      assert.strictEqual(h.degradedReason, 'broker-disconnected');
      assert.ok(h.disconnectedSince);
      assert.strictEqual(h.lastAckAt, null);
      assert.ok(Number.isFinite(h.monotonicMs));
      assert.ok(h.updatedAt);
      assert.strictEqual(h.endpoint, 'resident');
      assert.strictEqual(h.disconnectCount, 0); // corrupt seed -> 0
      // Proxy record for doctor: source+hash+mtime only, no value.
      // No proxy.env and no env proxy: source none, direct connect
      // stated in the startup log (not silent, not an error).
      assert.match(status.proxy.hash, /^[0-9a-f]{64}$/);
      assert.strictEqual(status.proxy.present, false);
      assert.strictEqual(status.proxy.mtimeMs, null);
      assert.strictEqual(status.proxy.lastRebuildAt, null);
      assert.strictEqual(status.proxy.source, 'none');
      assert.strictEqual(h.proxyHash, status.proxy.hash);
      assert.strictEqual(h.proxySource, 'none');
      assert.ok(daemonErr.includes('proxySource=none') &&
        daemonErr.includes('无代理，直连'), daemonErr);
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
    // Broker-down daemon stays alive and retries on its own ladder:
    // reconnectAttempts grows, process does not crash-loop.
    let attempts = 0;
    for (let i = 0; i < 40 && attempts < 2; i++) {
      const st = await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
      attempts = st.health.reconnectAttempts;
      if (attempts < 2) await new Promise(r => setTimeout(r, 100));
    }
    check('broker reconnect attempts grow while daemon stays alive', () => {
      assert.ok(attempts >= 2, 'attempts=' + attempts);
    });
    const bad = await request(env.MB_DAEMON_SOCKET, { cmd: 'nope' }, 5000);
    check('unknown cmd rejected', () => assert.strictEqual(bad.ok, false));
    // IPC bounds: >4MiB without a newline is refused, daemon stays up;
    // a second line on one connection does not re-dispatch.
    const net = require('net');
    const rawExchange = (writes) => new Promise((resolve) => {
      const c = net.connect(env.MB_DAEMON_SOCKET);
      let out = '';
      c.on('data', d => { out += d; });
      c.on('error', () => resolve(out));
      c.on('close', () => resolve(out));
      c.on('connect', async () => {
        for (const w of writes) { c.write(w); await new Promise(r => setTimeout(r, 150)); }
        setTimeout(() => { c.destroy(); resolve(out); }, 600);
      });
    });
    const big = await rawExchange(['x'.repeat(IPC_MAX_BYTES + 1024)]);
    const pingAfter = await request(env.MB_DAEMON_SOCKET, { cmd: 'ping' }, 5000);
    const qBefore = (await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000)).queueRemaining;
    const twice = await rawExchange([
      JSON.stringify({ cmd: 'send', body: 'once only' }) + '\n',
      JSON.stringify({ cmd: 'send', body: 'once only' }) + '\n']);
    const qAfter = (await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000)).queueRemaining;
    check('IPC oversize refused, second line not re-dispatched', () => {
      assert.ok(big.includes('request too large'), big.slice(0, 120));
      assert.strictEqual(pingAfter.ok, true);
      assert.strictEqual(qAfter, qBefore + 1, twice.slice(0, 200));
    });
    // IPC shape guard + catch-all (G30): malformed req gets a fixed
    // error; a handler throw replies fixed wording + error class,
    // never e.message (which here would echo the peer value).
    const malformed = [];
    for (const line of ['null', '[]', '"ping"', '{"cmd":42}',
        '{"cmd":""}'])
      malformed.push(await rawExchange([line + '\n']));
    const catchAll = await request(env.MB_DAEMON_SOCKET,
      { cmd: 'visibility', peer: 'pasted-secret-peer',
        ownerVisible: true }, 5000);
    check('IPC malformed req fixed error, catch-all no echo (G30)', () => {
      for (const out of malformed)
        assert.ok(out.includes('"error":"bad request"'), out);
      assert.strictEqual(catchAll.ok, false);
      assert.strictEqual(catchAll.error, 'internal error (Error)');
      assert.ok(!JSON.stringify(catchAll).includes('pasted-secret'));
    });
    // G55 server end: a send line whose multi-byte body is split
    // across chunks queues whole; a half-close with a residual
    // incomplete sequence (or a half line) gets a fixed error
    // reply at once instead of silence until the first-line
    // deadline, and the daemon stays up.
    const sendLine = Buffer.from(JSON.stringify(
      { cmd: 'send', body: '中文跨chunk' }) + '\n', 'utf8');
    const cut = sendLine.indexOf(0xe4) + 1; // inside 中
    const splitReply = await rawExchange(
      [sendLine.subarray(0, cut), sendLine.subarray(cut)]);
    const rawHalfClose = (data) => new Promise((resolve) => {
      const c = net.connect(env.MB_DAEMON_SOCKET);
      let out = '';
      c.on('data', d => { out += d; });
      c.on('error', () => resolve(out));
      c.on('close', () => resolve(out));
      c.on('connect', () => c.end(data));
      setTimeout(() => { c.destroy(); resolve(out); }, 3000);
    });
    const residualReply = await rawHalfClose(Buffer.concat([
      Buffer.from('{"cmd":"ping","x":"'),
      Buffer.from('中', 'utf8').subarray(0, 2)]));
    const halfReply = await rawHalfClose('{"cmd":"pin');
    const pingAfterG55 = await request(
      env.MB_DAEMON_SOCKET, { cmd: 'ping' }, 5000);
    check('G55 IPC server decoder: split body queues, residual fixed error', () => {
      assert.ok(splitReply.includes('"queued":true'), splitReply);
      assert.ok(residualReply.includes('"error":"incomplete utf-8"'),
        residualReply);
      assert.ok(halfReply.includes('"error":"incomplete request"'),
        halfReply);
      assert.strictEqual(pingAfterG55.ok, true);
    });
    const vis = await request(env.MB_DAEMON_SOCKET,
      { cmd: 'visibility', peer: 'miumiu', ownerVisible: true }, 15000);
    for (let i = 0; i < 30 &&
      !daemonErr.includes('visibility-change 审计记录失败'); i++)
      await new Promise(r => setTimeout(r, 100));
    check('visibility-change audit failure is logged, not silent', () => {
      assert.ok(daemonErr.includes(
        'visibility-change 审计记录失败 (audit, actor=mua ' +
        'scope=project-private peer=miumiu)'), daemonErr);
      assert.strictEqual(vis.ownerVisible, true);
    });
    // G50: IPC connection bound — 64 idle connections admitted,
    // the next is refused/destroyed, admitted daemon recovers
    // once the idle ones go away.
    // The preceding request can still occupy a slot until the daemon
    // observes its close. Refill any refused sockets before testing the
    // 65th connection, and verify all 64 are actually open.
    let idle = [];
    for (let i = 0; i < 10; i++) {
      while (idle.length < IPC_MAX_CONNECTIONS) {
        const c = net.connect(env.MB_DAEMON_SOCKET);
        c.on('error', () => {});
        idle.push(c);
      }
      await new Promise(r => setTimeout(r, 100));
      idle = idle.filter(c => !c.destroyed);
      if (idle.filter(c => c.readyState === 'open').length === IPC_MAX_CONNECTIONS) break;
    }
    assert.strictEqual(idle.filter(c => c.readyState === 'open').length, IPC_MAX_CONNECTIONS);
    let excessRefused = false;
    try {
      await request(env.MB_DAEMON_SOCKET, { cmd: 'ping' }, 1500);
    } catch (e) { excessRefused = true; }
    for (const c of idle) c.destroy();
    let recovered = false;
    for (let i = 0; i < 40 && !recovered; i++) {
      try {
        recovered = (await request(env.MB_DAEMON_SOCKET,
          { cmd: 'ping' }, 1000)).ok === true;
      } catch (e) { await new Promise(r => setTimeout(r, 100)); }
    }
    check('G50 IPC maxConnections: excess refused, then recovers', () => {
      assert.strictEqual(excessRefused, true);
      assert.strictEqual(recovered, true);
    });
    const stopped = await run(['stop'], env);
    check('stop accepted', () => assert.strictEqual(stopped.code, 0));
    await new Promise(r => daemon.on('exit', r));
    check('daemon exited and socket removed', () => {
      assert.ok(!fs.existsSync(env.MB_DAEMON_SOCKET));
    });
    // Persistent queue verification: queued ciphertext survives a
    // full daemon restart and is still pending (not lost, not acked).
    const daemon2 = spawn(process.execPath,
      [path.join(__dirname, 'daemon.js')], { env });
    try {
      for (let i = 0; i < 50 && !(await daemonRunning(env.MB_DAEMON_SOCKET)); i++)
        await new Promise(r => setTimeout(r, 100));
      const status3 = await request(env.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
      check('queue persists across daemon restart', () => {
        // hello + IPC once-only send + G55 split-chunk send +
        // queued visibility-change event
        assert.strictEqual(status3.queueRemaining, 4);
        const q = fs.readFileSync(path.join(root, 'outbox-queue.json'), 'utf8');
        assert.ok(q.includes('payload=') && !q.includes('hello daemon'));
      });
      await request(env.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
      await new Promise(r => daemon2.on('exit', r));
    } finally {
      try { daemon2.kill('SIGKILL'); } catch (e) {}
    }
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
    MB_QUEUE_MAX: '3',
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
    // One slot left. A distribution without its body must not land,
    // and an unsent rotation must change neither memory nor disk.
    const ringFile = path.join(keysDir, 'test-room-group.json');
    const beforeRing = fs.readFileSync(ringFile);
    const beforeQueue = fs.readFileSync(genv.MB_QUEUE_FILE);
    const batch = { cmd: 'send', group: true, rotate: 'periodic', body: 'rotate and send' };
    const refused = await request(genv.MB_DAEMON_SOCKET, batch, 5000);
    const afterRefusal = await request(genv.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
    check('offline group batch with one slot left leaves queue and ring intact', () => {
      assert.strictEqual(refused.status, 'no-ack');
      assert.strictEqual(refused.queued, false);
      assert.strictEqual(refused.attempts, 0);
      assert.strictEqual(refused.group.epoch, 1);
      assert.strictEqual(afterRefusal.group.epoch, 1);
      assert.strictEqual(afterRefusal.queueRemaining, 2);
      assert.strictEqual(afterRefusal.queueByRecipient[0].depth, 2);
      assert.ok(fs.readFileSync(genv.MB_QUEUE_FILE).equals(beforeQueue));
      assert.ok(fs.readFileSync(ringFile).equals(beforeRing));
    });
    const q = new (require('./queue').OfflineQueue)(genv.MB_QUEUE_FILE);
    q.ack(rot.id);
    const retry = await request(genv.MB_DAEMON_SOCKET, batch, 5000);
    check('offline retry advances once and queues distribution before body', () => {
      assert.strictEqual(retry.status, 'queued');
      assert.strictEqual(retry.group.epoch, 2);
      const items = q.list();
      assert.deepStrictEqual(items.map(i => i.id), [gsend.id, ...retry.ids]);
      assert.deepStrictEqual(items.slice(1).map(i =>
        JSON.parse(i.payload.text.slice(8)).kind), ['group-key', 'group-msg']);
      assert.strictEqual(JSON.parse(fs.readFileSync(ringFile)).currentEpoch, 2);
    });
    const fullRing = fs.readFileSync(ringFile);
    const full = await request(genv.MB_DAEMON_SOCKET,
      { cmd: 'send', group: true, body: 'no room' }, 5000);
    check('full queue does not count unsent messages or claim queued', () => {
      assert.strictEqual(full.status, 'no-ack');
      assert.strictEqual(full.queued, false);
      assert.ok(fs.readFileSync(ringFile).equals(fullRing));
    });
    await request(genv.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
    await new Promise(r => gdaemon.on('exit', r));
  } finally {
    try { gdaemon.kill('SIGKILL'); } catch (e) {}
    fs.rmSync(root, { recursive: true, force: true });
  }
  // Supervisor: bounded exponential backoff, exit reason persisted,
  // IPC stop is intentional (no restart), crash loop gives up.
  check('supervisor config defaults + guardian ladders', () => {
    const cfg = supervisorConfigFromEnv({});
    assert.strictEqual(cfg.maxRestarts, 5);
    assert.strictEqual(cfg.degradedThreshold, 5);
    assert.strictEqual(cfg.backoffMs, 1000);
    assert.strictEqual(cfg.maxBackoffMs, 60000);
    assert.strictEqual(cfg.degradedBackoffMs, 60000);
    assert.strictEqual(cfg.degradedMaxBackoffMs, 300000);
    assert.strictEqual(cfg.stableMs, 120000);
    assert.strictEqual(cfg.heartbeatMs, 15000);
    // Clamped, not rejected: legal integers pull to the bound,
    // illegal literals fall back to the 15000 default.
    assert.strictEqual(supervisorConfigFromEnv(
      { MB_SUPERVISOR_HEARTBEAT_MS: '200' }).heartbeatMs, 1000);
    assert.strictEqual(supervisorConfigFromEnv(
      { MB_SUPERVISOR_HEARTBEAT_MS: '86400000' }).heartbeatMs, 60000);
    assert.strictEqual(supervisorConfigFromEnv(
      { MB_SUPERVISOR_HEARTBEAT_MS: '15000' }).heartbeatMs, 15000);
    assert.strictEqual(supervisorConfigFromEnv(
      { MB_SUPERVISOR_HEARTBEAT_MS: '0' }).heartbeatMs, 15000);
    assert.strictEqual(supervisorConfigFromEnv(
      { MB_SUPERVISOR_HEARTBEAT_MS: '15s' }).heartbeatMs, 15000);
    // 1/2/4/8/16 then degraded 60/120/300 cap — never gives up.
    assert.deepStrictEqual([1, 2, 3, 4, 5, 6, 7, 8, 9].map(
      n => restartDelayMs(n, cfg)),
      [1000, 2000, 4000, 8000, 16000, 60000, 120000, 300000, 300000]);
  });
  check('readSupervisorStatus: updatedAt only, never reader-freshened, no pids', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-status-'));
    const sock = path.join(dir, 'daemon.sock');
    const now = Date.parse('2026-12-16T05:00:00Z');
    assert.strictEqual(readSupervisorStatus(sock, {}, now).supervised, false);
    fs.writeFileSync(path.join(dir, 'daemon-supervisor.json'), JSON.stringify({
      supervisorPid: 111, childPid: 222, totalRestarts: 7,
      consecutiveRestarts: 5, gaveUp: true,
      lastExit: { at: '2026-12-16T04:00:00.000Z', code: 1, signal: null, uptimeMs: 10 },
      intentionalStop: false, stopReason: null,
      watchdogRestarts: 2,
      lastWatchdog: { at: '2026-12-16T04:30:00.000Z',
        reason: 'unhealthy 95000ms', childPid: 222 },
      config: { heartbeatMs: 15000 },
      startedAt: '2026-12-16T03:00:00.000Z', codeVersion: 'abc123def456',
      updatedAt: '2026-12-16T04:00:00.000Z' }));
    const st = readSupervisorStatus(sock, { MB_SUPERVISED: '1' }, now);
    assert.strictEqual(st.supervised, true);
    assert.strictEqual(st.consecutiveRestarts, 5);
    assert.strictEqual(st.totalRestarts, 7);
    assert.strictEqual(st.gaveUp, true);
    assert.strictEqual(st.lastExit.code, 1);
    assert.strictEqual(st.updatedAt, '2026-12-16T04:00:00.000Z');
    assert.strictEqual(st.supervisorStartedAt, '2026-12-16T03:00:00.000Z');
    assert.strictEqual(st.supervisorCodeVersion, 'abc123def456');
    assert.match(codeVersion(), /^[0-9a-f]{12}$/);
    assert.match(modulesVersion(), /^[0-9a-f]{12}$/);
    assert.strictEqual(modulesVersion(),
      require('./code-version').modulesVersion());
    assert.strictEqual(st.heartbeatMs, 15000);
    // Negative/non-integer state-file heartbeat -> null (unknown),
    // never passed through to throw in signPresence; positive
    // out-of-range values clamp like the wire normalize.
    for (const [raw, want] of [[-1, null], [0, null], [1.5, null],
        ['15000', null], [200, 1000], [86400000, 60000]]) {
      fs.writeFileSync(path.join(dir, 'daemon-supervisor.json'),
        JSON.stringify({ config: { heartbeatMs: raw },
          updatedAt: '2026-12-16T04:00:00.000Z' }));
      assert.strictEqual(
        readSupervisorStatus(sock, { MB_SUPERVISED: '1' }, now).heartbeatMs,
        want, 'heartbeatMs ' + raw);
    }
    assert.strictEqual(st.watchdogRestarts, 2);
    assert.strictEqual(st.lastWatchdog.reason, 'unhealthy 95000ms');
    assert.ok(!('childPid' in st.lastWatchdog));
    assert.ok(!('checkedAt' in st)); // reader must not freshen freshness
    assert.ok(!('supervisorPid' in st) && !('childPid' in st));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  check('readSupervisorStatus: ENOENT silent, corrupt warns path-only once', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-sup-corrupt-'));
    const sock = path.join(dir, 'daemon.sock');
    const stateFile = path.join(dir, 'daemon-supervisor.json');
    const logs = [];
    const origError = console.error;
    console.error = (m) => logs.push(String(m));
    try {
      const missing = readSupervisorStatus(sock, { MB_SUPERVISED: '1' });
      assert.strictEqual(missing.supervised, true);
      assert.strictEqual(missing.totalRestarts, null);
      assert.deepStrictEqual(logs, []); // ENOENT stays silent
      fs.writeFileSync(stateFile, 'STATUS-SECRET{');
      const corrupt = readSupervisorStatus(sock, { MB_SUPERVISED: '1' });
      assert.strictEqual(corrupt.supervised, true);
      assert.strictEqual(corrupt.totalRestarts, null);
      assert.strictEqual(logs.length, 1);
      assert.ok(logs[0].includes(stateFile) &&
        logs[0].includes('supervisor status'), logs[0]);
      assert.ok(!logs[0].includes('STATUS-SECRET'), logs[0]);
      // Presence-heartbeat repeats of the same damage stay throttled.
      readSupervisorStatus(sock, { MB_SUPERVISED: '1' });
      assert.strictEqual(logs.length, 1);
    } finally {
      console.error = origError;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  const root2 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-supervisor-test-'));
  const keys2 = path.join(root2, 'keys');
  fs.mkdirSync(keys2, { recursive: true });
  genKeys(keys2, 'mua');
  fs.writeFileSync(path.join(keys2, 'miumiu-public-keys.json'),
    JSON.stringify(genKeys(root2, 'peer')));
  const senv = { ...env, MB_KEYS_DIR: keys2,
    MB_INBOX: path.join(root2, 'inbox'),
    MB_DAEMON_SOCKET: path.join(root2, 'daemon.sock'),
    MB_QUEUE_FILE: path.join(root2, 'queue.json'),
    MB_DEDUP_FILE: path.join(root2, 'dedup.json'),
    MB_SUPERVISOR_BACKOFF_MS: '50', MB_SUPERVISOR_MAX_BACKOFF_MS: '100',
    MB_SUPERVISOR_STATE: path.join(root2, 'daemon-supervisor.json'),
    MB_SUPERVISOR_HEARTBEAT_MS: '1000' };
  delete senv.MB_ROOM;
  const statePath = path.join(root2, 'daemon-supervisor.json');
  // Corrupt prior state: supervise seed must warn (path only),
  // reset counters to 0 and still bring the daemon up.
  fs.writeFileSync(statePath, 'SUPERVISE-SEED-SECRET{');
  const readState = () => JSON.parse(fs.readFileSync(statePath, 'utf8'));
  const waitFor = async (fn, ms = 8000) => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (await fn()) return true;
      await new Promise(r => setTimeout(r, 50));
    }
    return false;
  };
  const supervisor = spawn(process.execPath,
    [path.join(__dirname, 'daemon.js'), 'supervise'], { env: senv });
  let supErr = '';
  supervisor.stderr.on('data', d => { supErr += d; });
  try {
    assert.ok(await waitFor(() => daemonRunning(senv.MB_DAEMON_SOCKET)),
      'supervised daemon up: ' + supErr);
    const st1 = await request(senv.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
    check('supervised daemon reports supervised=true', () => {
      assert.strictEqual(st1.supervised, true);
      assert.ok(readState().childPid > 0);
    });
    assert.ok(await waitFor(() => supErr.includes('supervise 计数种子')),
      'supervise seed warn: ' + supErr);
    check('corrupt supervisor state: supervise seed warns path-only, counters reset', () => {
      assert.ok(supErr.includes('supervisor 状态文件损坏/不可读' +
        '（supervise 计数种子，SyntaxError）(' + statePath + ')'), supErr);
      assert.ok(!supErr.includes('SUPERVISE-SEED-SECRET'), supErr);
      assert.strictEqual(readState().totalRestarts, 0);
      assert.strictEqual(readState().watchdogRestarts, 0);
    });
    const hb1 = readState().updatedAt;
    // Heartbeat floor is now 1000ms (clamped): wait for the rewrite
    // instead of a fixed sleep shorter than one cycle.
    assert.ok(await waitFor(() =>
      Date.parse(readState().updatedAt) > Date.parse(hb1), 4000),
      'supervisor heartbeat rewrites state file');
    check('supervisor heartbeat rewrites state file periodically', () => {
      assert.ok(Date.parse(readState().updatedAt) > Date.parse(hb1),
        hb1 + ' -> ' + readState().updatedAt);
      assert.strictEqual(readState().config.heartbeatMs, 1000);
    });
    const dup = await run(['supervise'], senv);
    check('second supervisor refused by lock', () => {
      assert.strictEqual(dup.code, 0, dup.stderr);
      assert.ok(dup.stderr.includes('已有 supervisor'), dup.stderr);
    });
    // External kill (the original incident): supervisor must pull the
    // daemon back and persist signal/uptime/restart count/delay.
    const killedPid = readState().childPid;
    process.kill(killedPid, 'SIGKILL');
    assert.ok(await waitFor(async () =>
      (await daemonRunning(senv.MB_DAEMON_SOCKET)) &&
      readState().childPid && readState().childPid !== killedPid),
      'daemon restarted after SIGKILL: ' + supErr);
    check('exit reason + restart count/delay persisted', () => {
      const s = readState();
      assert.strictEqual(s.lastExit.signal, 'SIGKILL');
      assert.strictEqual(s.lastExit.code, null);
      assert.ok(s.lastExit.uptimeMs >= 0);
      assert.strictEqual(s.totalRestarts, 1);
      assert.strictEqual(s.consecutiveRestarts, 1);
      assert.ok(supErr.includes('signal=SIGKILL'), supErr);
    });
    // IPC stop is intentional: supervisor exits 0, daemon stays down.
    const supExit = new Promise(r => supervisor.on('exit', (code, signal) =>
      r({ code, signal })));
    await request(senv.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
    const se = await supExit;
    await new Promise(r => setTimeout(r, 300));
    check('IPC stop not restarted, supervisor exits 0', () => {
      assert.strictEqual(se.code, 0, supErr);
      assert.strictEqual(fs.existsSync(senv.MB_DAEMON_SOCKET), false);
      assert.ok(!fs.existsSync(path.join(root2, 'daemon-supervisor.lock')));
      assert.strictEqual(readState().intentionalStop, true);
      assert.strictEqual(readState().stopReason, 'ipc-stop');
    });
    assert.strictEqual(await daemonRunning(senv.MB_DAEMON_SOCKET), false);
    // Stale lock whose pid was reused by a live unrelated process
    // (host restart): must be reclaimed, not block recovery forever.
    // process.pid is this test runner — alive, but not a supervisor.
    if (fs.existsSync('/proc/self/cmdline')) {
      fs.writeFileSync(path.join(root2, 'daemon-supervisor.lock'),
        String(process.pid));
      const sup2 = spawn(process.execPath,
        [path.join(__dirname, 'daemon.js'), 'supervise'], { env: senv });
      let sup2Err = '';
      sup2.stderr.on('data', d => { sup2Err += d; });
      try {
        assert.ok(await waitFor(() => daemonRunning(senv.MB_DAEMON_SOCKET)),
          'stale lock with reused pid reclaimed: ' + sup2Err);
        check('stale supervisor lock (reused pid) reclaimed', () => {
          assert.strictEqual(
            parseInt(fs.readFileSync(
              path.join(root2, 'daemon-supervisor.lock'), 'utf8'), 10),
            sup2.pid);
        });
        const sup2Exit = new Promise(r => sup2.on('exit', c => r(c)));
        await request(senv.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
        assert.strictEqual(await sup2Exit, 0, sup2Err);
      } finally {
        try { sup2.kill('SIGKILL'); } catch (e) {}
      }
    }
  } finally {
    try { supervisor.kill('SIGKILL'); } catch (e) {}
  }
  // Crash loop (bad config: no topic): guardian enters degraded
  // slow-retry and NEVER permanently gives up — supervisor stays
  // alive, degraded+reason persisted, gaveUp stays false. Only an
  // explicit signal stops it.
  const badEnv = { ...senv, MB_TOPIC: '',
    MB_DAEMON_SOCKET: path.join(root2, 'bad.sock'),
    MB_SUPERVISOR_DEGRADED_THRESHOLD: '2', MB_SUPERVISOR_BACKOFF_MS: '10',
    MB_SUPERVISOR_DEGRADED_BACKOFF_MS: '30',
    MB_SUPERVISOR_DEGRADED_MAX_BACKOFF_MS: '50',
    MB_SUPERVISOR_HEALTH_POLL_MS: '50',
    MB_SUPERVISOR_STATE: path.join(root2, 'bad-supervisor.json'),
    MB_SUPERVISOR_LOCK: path.join(root2, 'bad-supervisor.lock') };
  const badSup = spawn(process.execPath,
    [path.join(__dirname, 'daemon.js'), 'supervise'], { env: badEnv });
  let badErr = '', badExited = null;
  badSup.stderr.on('data', d => { badErr += d; });
  badSup.on('exit', (code, signal) => { badExited = { code, signal }; });
  const badState = () => JSON.parse(
    fs.readFileSync(badEnv.MB_SUPERVISOR_STATE, 'utf8'));
  assert.ok(await waitFor(() => {
    try { const st = badState();
      return st.degraded && st.consecutiveRestarts >= 3; }
    catch (e) { return false; }
  }, 8000), 'supervisor enters degraded: ' + badErr);
  check('crash loop degraded slow-retry, never gaveUp, still alive', () => {
    const st = badState();
    assert.strictEqual(st.degraded, true);
    assert.match(st.degradedReason, /crash-loop/);
    assert.strictEqual(st.gaveUp, false);
    assert.strictEqual(st.lastExit.code, 1);
    assert.ok(st.nextRestartDelayMs === null ||
      st.nextRestartDelayMs <= 50, JSON.stringify(st));
    assert.strictEqual(badExited, null); // did not give up / exit
    assert.ok(badErr.includes('DEGRADED'), badErr);
  });
  const before = badState().totalRestarts;
  assert.ok(await waitFor(() => badState().totalRestarts > before, 8000),
    'degraded supervisor keeps retrying: ' + badErr);
  check('degraded supervisor keeps retrying (totalRestarts grows)', () => {
    assert.ok(badState().totalRestarts > before);
    assert.strictEqual(badExited, null);
  });
  badSup.kill('SIGTERM');
  assert.ok(await waitFor(() => badExited !== null, 8000),
    'supervisor stops on signal: ' + badErr);
  check('signal stops degraded supervisor, lock released', () => {
    assert.strictEqual(badExited.code, 0, badErr);
    assert.ok(!fs.existsSync(badEnv.MB_SUPERVISOR_LOCK));
  });
  // Watchdog: recovery attempts truly frozen — a silent fake
  // mqtt client never emits connect/close/offline/error, so no
  // reconnect is ever scheduled and no attempt ever stamps,
  // while IPC health keeps answering. (G55: the old injection
  // stretched the reconnect unit to 60000 so no attempt fired —
  // that decoupled the stale bound from the ladder the daemon
  // rides, and is exactly the legal long-outage shape the
  // derived bound now protects; unit stays 50 here, so the
  // effective bound is max(1000, 30*50*1.2+10000)=11800 and the
  // kill must wait for it, past watchdogMs=2500.) The
  // supervisor must restart the alive-but-stuck daemon, record
  // it as a watchdog restart, and NOT count it toward crash-loop.
  const wdFakeMqtt = path.join(root2, 'wd-fake-mqtt.js');
  fs.writeFileSync(wdFakeMqtt, `
    const Module = require('module');
    const { EventEmitter } = require('events');
    const orig = Module._load;
    class Silent extends EventEmitter {
      constructor(opts) { super(); this.options = opts; }
      subscribe(t, o, cb) { if (typeof o === 'function') cb = o;
        cb && cb(null, [{ topic: t, qos: 1 }]); }
      unsubscribe(t, cb) { cb && cb(null); }
      publish(t, p, o, cb) { if (typeof o === 'function') cb = o;
        cb && cb(null); }
      end() {} reconnect() {}
    }
    Module._load = function (req, ...a) {
      if (req === 'mqtt') return { connect: (url, opts) =>
        new Silent(opts) };
      return orig.call(this, req, ...a);
    };
  `);
  const wdEnv = { ...senv,
    NODE_OPTIONS: '--require ' + wdFakeMqtt,
    MB_DAEMON_SOCKET: path.join(root2, 'wd.sock'),
    MB_QUEUE_FILE: path.join(root2, 'wd-queue.json'),
    MB_DEDUP_FILE: path.join(root2, 'wd-dedup.json'),
    MB_BROKER_RECONNECT_UNIT_MS: '50',
    MB_SUPERVISOR_WATCHDOG_MS: '2500',
    MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS: '1000',
    MB_SUPERVISOR_HEALTH_POLL_MS: '100',
    MB_SUPERVISOR_STATE: path.join(root2, 'wd-supervisor.json'),
    MB_SUPERVISOR_LOCK: path.join(root2, 'wd-supervisor.lock') };
  const wdSup = spawn(process.execPath,
    [path.join(__dirname, 'daemon.js'), 'supervise'], { env: wdEnv });
  let wdErr = '';
  wdSup.stderr.on('data', d => { wdErr += d; });
  const wdState = () => JSON.parse(
    fs.readFileSync(wdEnv.MB_SUPERVISOR_STATE, 'utf8'));
  try {
    assert.ok(await waitFor(() => daemonRunning(wdEnv.MB_DAEMON_SOCKET)),
      'watchdog-test daemon up: ' + wdErr);
    const wdFirstPid = wdState().childPid;
    // Past watchdogMs (2500) but inside the derived attempt-stale
    // bound (11800): the first child must NOT be killed yet.
    await new Promise(r => setTimeout(r, 4000));
    check('G55 watchdog waits for derived attempt-stale bound', () => {
      const st = wdState();
      assert.strictEqual(st.childPid, wdFirstPid, wdErr);
      assert.strictEqual(st.watchdogRestarts, 0);
      assert.strictEqual(st.config.brokerReconnectUnitMs, 50);
      assert.strictEqual(st.config.watchdogAttemptStaleMs, 11800);
    });
    assert.ok(await waitFor(() => {
      try { const st = wdState();
        return st.watchdogRestarts >= 1 && st.childPid &&
          st.childPid !== wdFirstPid; }
      catch (e) { return false; }
    }, 20000), 'watchdog restarts stuck daemon: ' + wdErr);
    check('watchdog restart recorded, not crash-loop', () => {
      const st = wdState();
      assert.ok(st.watchdogRestarts >= 1);
      assert.ok(st.lastWatchdog && /no recovery attempt/.test(
        st.lastWatchdog.reason), JSON.stringify(st.lastWatchdog));
      assert.strictEqual(st.consecutiveRestarts, 0);
      assert.strictEqual(st.degraded, false);
      assert.ok(wdErr.includes('watchdog'), wdErr);
    });
    const wdExit = new Promise(r => wdSup.on('exit', c => r(c)));
    // The watchdog may restart the daemon again before the stop
    // lands; retry until a live daemon accepts it.
    assert.ok(await waitFor(async () => {
      try {
        await request(wdEnv.MB_DAEMON_SOCKET, { cmd: 'stop' }, 1000);
        return true;
      } catch (e) { return false; }
    }, 8000), 'watchdog-test daemon accepts stop: ' + wdErr);
    assert.strictEqual(await wdExit, 0, wdErr);
  } finally {
    try { wdSup.kill('SIGKILL'); } catch (e) {}
  }
  fs.rmSync(root2, { recursive: true, force: true });


  // Behavioral inbound tests via a fake mqtt preload: the real
  // serve() handler is fed envelopes over stdin, publishes are
  // logged to a file. Covers (a) inbox write failure ENOTDIR:
  // no ACK, no dedup, recovery redelivery lands exactly once;
  // (b) presence roster diff on true rotation join/leave.
  {
    const root3 = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-fake-mqtt-'));
    const keys3 = path.join(root3, 'keys');
    fs.mkdirSync(keys3, { recursive: true });
    const pubOf = {};
    for (const name of ['mua', 'miumiu', 'owner', 'taotao']) {
      pubOf[name] = genKeys(name === 'mua' ? keys3 : root3, name);
      if (name !== 'mua') fs.writeFileSync(
        path.join(keys3, name + '-public-keys.json'),
        JSON.stringify({ from: name, ...pubOf[name] }));
    }
    // Peer-side keys for crafting a pairwise envelope miumiu->mua.
    const peerKeys = path.join(root3, 'peer-keys');
    fs.mkdirSync(peerKeys, { recursive: true });
    fs.renameSync(path.join(root3, 'miumiu-x25519-private.pem'),
      path.join(peerKeys, 'miumiu-x25519-private.pem'));
    fs.renameSync(path.join(root3, 'miumiu-ed25519-private.pem'),
      path.join(peerKeys, 'miumiu-ed25519-private.pem'));
    fs.writeFileSync(path.join(peerKeys, 'mua-public-keys.json'),
      JSON.stringify({ from: 'mua', ...pubOf.mua }));
    const fakeMqtt = path.join(root3, 'fake-mqtt.js');
    fs.writeFileSync(fakeMqtt, `
      const Module = require('module'), fs = require('fs');
      const { EventEmitter } = require('events');
      const orig = Module._load;
      const log = (o) => fs.appendFileSync(
        process.env.MB_TEST_MQTT_LOG, JSON.stringify(o) + '\\n');
      class Fake extends EventEmitter {
        constructor(opts) { super(); this.options = opts; }
        subscribe(t, o, cb) { log({ op: 'subscribe', topic: t });
          if (typeof o === 'function') cb = o;
          if (t === process.env.MB_TOPIC &&
              process.env.MB_TEST_SUBACK_REFUSE_MAIN === '1' &&
              !this._refusedMain) {
            this._refusedMain = true;
            cb && cb(null, [{ topic: t, qos: 128 }]); return;
          }
          cb && cb(null, [{ topic: t, qos: 1 }]); }
        unsubscribe(t, cb) { log({ op: 'unsubscribe', topic: t });
          cb && cb(null); }
        publish(t, p, o, cb) { log({ op: 'publish', topic: t,
          payload: String(p) });
          if (typeof o === 'function') cb = o;
          const delay = Number(
            process.env.MB_TEST_OFFLINE_PUBLISH_DELAY_MS || 0);
          if (delay > 0 && String(p).includes('"state":"offline"')) {
            setTimeout(() => { log({ op: 'publish-cb', topic: t });
              cb && cb(null); }, delay);
            return;
          }
          cb && cb(null); }
        end() {} reconnect() {}
      }
      let client = null;
      Module._load = function (req, ...a) {
        if (req === 'mqtt') return { connect: (url, opts) => {
          client = new Fake(opts);
          process.nextTick(() => client.emit('connect'));
          return client; } };
        return orig.call(this, req, ...a);
      };
      let buf = '';
      process.stdin.on('data', (d) => { buf += d; let i;
        while ((i = buf.indexOf('\\n')) >= 0) {
          const line = buf.slice(0, i); buf = buf.slice(i + 1);
          if (line && client) client.emit('message',
            process.env.MB_TOPIC, Buffer.from(line));
        } });
    `);
    const wait3 = async (fn, ms = 8000) => {
      const deadline = Date.now() + ms;
      while (Date.now() < deadline) {
        if (await fn()) return true;
        await new Promise(r => setTimeout(r, 50));
      }
      return false;
    };
    const mqttLog = (file) => fs.existsSync(file)
      ? fs.readFileSync(file, 'utf8').trim().split('\n')
          .filter(Boolean).map(l => JSON.parse(l)) : [];

    // (a) ENOTDIR write failure, pairwise.
    const blocker = path.join(root3, 'blocker');
    fs.writeFileSync(blocker, 'not a directory');
    const logA = path.join(root3, 'mqtt-a.log');
    const envA = { ...process.env, HTTPS_PROXY: '', https_proxy: '',
      NODE_USE_ENV_PROXY: '',
      MB_PROXY_ENV: path.join(root3, 'proxy.env'),
      NODE_OPTIONS: '--require ' + fakeMqtt,
      MB_TEST_MQTT_LOG: logA,
      MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
      MB_SELF: 'mua', MB_PEER: 'miumiu', MB_PEERS: 'miumiu',
      MB_KEYS_DIR: keys3, MB_INBOX: path.join(blocker, 'inbox'),
      MB_BROKER: 'wss://127.0.0.1:9/mqtt',
      MB_DAEMON_SOCKET: path.join(root3, 'a.sock'),
      MB_QUEUE_FILE: path.join(root3, 'a-queue.json'),
      MB_QUEUE_POLL_MS: '250',
      MB_DEDUP_FILE: path.join(root3, 'a-dedup.json'),
      MB_PRESENCE: '0', MB_READ_RECEIPTS: '0',
      MB_SUPERVISOR_STATE: path.join(root3, 'a-supervisor.json') };
    delete envA.MB_ROOM;
    const daemonA = spawn(process.execPath,
      [path.join(__dirname, 'daemon.js')], { env: envA });
    let errA = '';
    daemonA.stderr.on('data', d => { errA += d; });
    try {
      assert.ok(await wait3(() => daemonRunning(envA.MB_DAEMON_SOCKET)),
        'fake-mqtt daemon A up: ' + errA);
      const { encryptText, loadKeys } = require('./crypto');
      const mid = crypto.randomUUID(), mts = new Date().toISOString();
      const envelope = JSON.stringify({ from: 'miumiu', id: mid, ts: mts,
        text: encryptText(JSON.stringify({ type: 'msg', body: '写失败重发' }),
          loadKeys(peerKeys, 'miumiu', 'mua'), 'miumiu', 'mua',
          { id: mid, ts: mts }) });
      daemonA.stdin.write(envelope + '\n');
      assert.ok(await wait3(() =>
        errA.includes('消息写 inbox 失败，不回 ACK')),
        'write failure logged: ' + errA);
      check('inbox write failure (ENOTDIR): no ACK, no dedup', () => {
        assert.ok(errA.includes('ENOTDIR'), errA);
        assert.strictEqual(mqttLog(logA)
          .filter(e => e.op === 'publish').length, 0);
        const dedupFile = envA.MB_DEDUP_FILE;
        assert.ok(!fs.existsSync(dedupFile) ||
          !fs.readFileSync(dedupFile, 'utf8').includes(mid));
      });
      fs.rmSync(blocker);
      fs.mkdirSync(blocker, { recursive: true });
      daemonA.stdin.write(envelope + '\n');
      assert.ok(await wait3(() => mqttLog(logA)
        .filter(e => e.op === 'publish').length === 1),
        'ACK after recovery: ' + errA);
      const inboxFiles = fs.readdirSync(path.join(blocker, 'inbox'));
      check('recovery redelivery lands exactly once, dedup recorded', () => {
        assert.strictEqual(inboxFiles.length, 1);
        assert.ok(fs.readFileSync(
          path.join(blocker, 'inbox', inboxFiles[0]), 'utf8')
          .includes('写失败重发'));
        assert.ok(fs.readFileSync(envA.MB_DEDUP_FILE, 'utf8').includes(mid));
      });
      daemonA.stdin.write(envelope + '\n');
      assert.ok(await wait3(() => mqttLog(logA)
        .filter(e => e.op === 'publish').length === 2),
        'duplicate re-ACK: ' + errA);
      check('third delivery re-ACKs, inbox still one file', () => {
        assert.strictEqual(
          fs.readdirSync(path.join(blocker, 'inbox')).length, 1);
      });
      // Delay a real signed ACK past two queue polls. The daemon's
      // background flush must not compete with the IPC flush.
      const sends = () => mqttLog(logA).filter(e => e.op === 'publish').slice(2);
      const pending = request(envA.MB_DAEMON_SOCKET,
        { cmd: 'send', body: 'slow ACK' }, 10000);
      assert.ok(await wait3(() => sends().length > 0), errA);
      const sentId = JSON.parse(sends()[0].payload).id;
      await new Promise(resolve => setTimeout(resolve, 550));
      const id = crypto.randomUUID(), ts = new Date().toISOString();
      const inner = JSON.stringify({ from: 'miumiu', type: 'ack', ack_id: sentId, ts });
      daemonA.stdin.write(JSON.stringify({ from: 'miumiu', id, ts,
        text: encryptText(inner, loadKeys(peerKeys, 'miumiu', 'mua'),
          'miumiu', 'mua', { id, ts }) }) + '\n');
      const reply = await pending;
      check('slow ACK across polls publishes once and reaches the IPC caller', () => {
        assert.strictEqual(reply.status, 'acked');
        assert.strictEqual(reply.id, sentId);
        assert.strictEqual(reply.queue.remaining, 0);
        assert.strictEqual(sends().length, 1);
      });
      await request(envA.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
      await new Promise(r => daemonA.on('exit', r));
    } finally {
      try { daemonA.kill('SIGKILL'); } catch (e) {}
    }

    // (c) Batch E2 group duplicate behavior: digest-hit duplicate
    // re-ACKs+re-reads once, in-window repeat is suppressed, and a
    // forged envelope reusing the delivered id publishes nothing.
    {
      const cKeys = {};
      const cPubs = {};
      for (const name of ['a', 'b', 'owner']) {
        cKeys[name] = path.join(root3, 'c-' + name + '-keys');
        fs.mkdirSync(cKeys[name], { recursive: true });
        cPubs[name] = genKeys(cKeys[name], name);
      }
      for (const name of ['a', 'b', 'owner'])
        for (const other of ['a', 'b', 'owner'])
          fs.writeFileSync(path.join(cKeys[name],
            other + '-public-keys.json'),
            JSON.stringify({ from: other, ...cPubs[other] }));
      const { openGroup, prepareGroupSend } = require('./groupwire');
      const aCtx = openGroup({ MB_ROOM: 'dup-room' },
        { keysDir: cKeys.a, self: 'a' });
      const prepared = prepareGroupSend(aCtx, 'dup behavior',
        { rotate: 'init', members: 'a,b,owner' });
      const envOf = (text) => {
        let id = crypto.randomUUID();
        try { id = JSON.parse(
          text.slice(text.indexOf('payload=') + 8)).mid || id; }
        catch (e) {}
        return JSON.stringify({ from: 'a', id,
          ts: new Date().toISOString(), text });
      };
      const logC = path.join(root3, 'mqtt-c.log');
      const envC = { ...envA, MB_TEST_MQTT_LOG: logC,
        MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
        MB_SELF: 'b', MB_PEER: 'a', MB_PEERS: 'a',
        MB_KEYS_DIR: cKeys.b, MB_ROOM: 'dup-room',
        MB_MEMBERS: 'a,b,owner',
        MB_INBOX: path.join(root3, 'inbox-c'),
        MB_DAEMON_SOCKET: path.join(root3, 'c.sock'),
        MB_QUEUE_FILE: path.join(root3, 'c-queue.json'),
        MB_DEDUP_FILE: path.join(root3, 'c-dedup.json'),
        MB_PRESENCE: '0', MB_READ_RECEIPTS: '1' };
      const daemonC = spawn(process.execPath,
        [path.join(__dirname, 'daemon.js')], { env: envC });
      let errC = '';
      daemonC.stderr.on('data', d => { errC += d; });
      const pubC = () => mqttLog(logC)
        .filter(e => e.op === 'publish').length;
      try {
        assert.ok(await wait3(() => daemonRunning(envC.MB_DAEMON_SOCKET)),
          'fake-mqtt daemon C up: ' + errC);
        daemonC.stdin.write(envOf(prepared.distributions[0]) + '\n');
        assert.ok(await wait3(() => pubC() === 1),
          'distribution ACK: ' + errC);
        const msgEnv = envOf(prepared.text);
        daemonC.stdin.write(msgEnv + '\n');
        assert.ok(await wait3(() => pubC() === 3),
          'message ACK+read: ' + errC);
        daemonC.stdin.write(msgEnv + '\n');
        assert.ok(await wait3(() => pubC() === 5),
          'duplicate re-ACK+re-read: ' + errC);
        daemonC.stdin.write(msgEnv + '\n');
        const forged = JSON.parse(msgEnv);
        forged.text = forged.text.replace(
          /"ciphertext_b64":"(.)/,
          (m, ch) => '"ciphertext_b64":"' + (ch === 'A' ? 'B' : 'A'));
        assert.notStrictEqual(forged.text, JSON.parse(msgEnv).text);
        daemonC.stdin.write(JSON.stringify(forged) + '\n');
        await new Promise(r => setTimeout(r, 600));
        check('E2 duplicate: in-window suppressed, forged zero publish',
          () => {
            assert.strictEqual(pubC(), 5, errC);
            assert.strictEqual(
              fs.readdirSync(envC.MB_INBOX)
                .filter(f => f.includes('dup-room')).length, 2);
          });
        await request(envC.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
        await new Promise(r => daemonC.on('exit', r));
      } finally {
        try { daemonC.kill('SIGKILL'); } catch (e) {}
      }
    }

    // (d) G50: main-topic SUBACK granted 128 = refusal. Health
    // must stay brokerConnected+not-subscribed (never lie), then
    // the retry ladder re-subscribes and only then connected.
    {
      const logD = path.join(root3, 'mqtt-d.log');
      const envD = { ...envA, MB_TEST_MQTT_LOG: logD,
        MB_TEST_SUBACK_REFUSE_MAIN: '1',
        MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
        MB_DAEMON_SOCKET: path.join(root3, 'd.sock'),
        MB_QUEUE_FILE: path.join(root3, 'd-queue.json'),
        MB_DEDUP_FILE: path.join(root3, 'd-dedup.json'),
        MB_BROKER_RECONNECT_UNIT_MS: '1000' };
      const daemonD = spawn(process.execPath,
        [path.join(__dirname, 'daemon.js')], { env: envD });
      let errD = '';
      daemonD.stderr.on('data', d => { errD += d; });
      try {
        let sawRefusedHealth = false, connectedD = false;
        for (let i = 0; i < 100 && !connectedD; i++) {
          try {
            const st = await request(envD.MB_DAEMON_SOCKET,
              { cmd: 'status' }, 1000);
            if (st.health.brokerConnected && !st.health.subscribed &&
                !st.connected &&
                st.health.lastError === 'subscribe-refused')
              sawRefusedHealth = true;
            connectedD = st.connected === true &&
              st.health.subscribed === true;
          } catch (e) {}
          if (!connectedD)
            await new Promise(r => setTimeout(r, 50));
        }
        const mainSubs = mqttLog(logD).filter(e =>
          e.op === 'subscribe' && e.topic === envD.MB_TOPIC).length;
        check('G50 main SUBACK 128: not-subscribed, ladder retries', () => {
          assert.strictEqual(sawRefusedHealth, true, errD);
          assert.strictEqual(connectedD, true, errD);
          assert.ok(mainSubs >= 2, 'main subscribes=' + mainSubs);
          assert.ok(errD.includes('subscribe-refused'), errD);
        });
        await request(envD.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
        await new Promise(r => daemonD.on('exit', r));
      } finally {
        try { daemonD.kill('SIGKILL'); } catch (e) {}
      }
    }

    // (e) G50: shutdown waits for the offline-presence publish
    // callback (exit 143 preserved), and a callback that never
    // lands forces exit at the 1s cap (exit 130 preserved).
    for (const [name, delay, signal, wantCode, minMs, maxMs] of [
        ['callback', '300', 'SIGTERM', 143, 250, 3000],
        ['timeout', '5000', 'SIGINT', 130, 900, 3000]]) {
      const logE = path.join(root3, 'mqtt-e-' + name + '.log');
      const envE = { ...envA, MB_TEST_MQTT_LOG: logE,
        MB_TEST_OFFLINE_PUBLISH_DELAY_MS: delay,
        MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
        MB_DAEMON_SOCKET: path.join(root3, 'e-' + name + '.sock'),
        MB_QUEUE_FILE: path.join(root3, 'e-' + name + '-queue.json'),
        MB_DEDUP_FILE: path.join(root3, 'e-' + name + '-dedup.json'),
        MB_PRESENCE: '1', MB_PRESENCE_HEARTBEAT_MS: '45000' };
      const daemonE = spawn(process.execPath,
        [path.join(__dirname, 'daemon.js')], { env: envE });
      let errE = '';
      daemonE.stderr.on('data', d => { errE += d; });
      try {
        assert.ok(await wait3(async () => {
          try {
            return (await request(envE.MB_DAEMON_SOCKET,
              { cmd: 'status' }, 1000)).connected;
          } catch (e) { return false; }
        }), 'shutdown-test daemon up (' + name + '): ' + errE);
        const exitP = new Promise(r =>
          daemonE.on('exit', (code, sig) => r({ code, sig })));
        const t0 = Date.now();
        daemonE.kill(signal);
        const exitE = await exitP;
        const elapsed = Date.now() - t0;
        const offline = mqttLog(logE).filter(e => e.op === 'publish' &&
          e.payload.includes('"state":"offline"'));
        const cbs = mqttLog(logE).filter(e => e.op === 'publish-cb');
        check('G50 shutdown offline presence ' + name +
            ': waits, exit ' + wantCode, () => {
          assert.strictEqual(exitE.code, wantCode,
            JSON.stringify(exitE) + errE);
          assert.ok(elapsed >= minMs && elapsed < maxMs,
            'elapsed=' + elapsed + 'ms ' + errE);
          assert.strictEqual(offline.length, 1, errE);
          if (name === 'callback')
            assert.strictEqual(cbs.length, 1,
              'exit only after publish callback');
          else
            assert.ok(errE.includes('离线 presence publish 回调超时'),
              errE);
        });
      } finally {
        try { daemonE.kill('SIGKILL'); } catch (e) {}
      }
    }

    // An online broker must not turn a refused rotation into a direct send.
    {
      const sock = path.join(root3, 'reject.sock');
      const log = path.join(root3, 'reject.log');
      const qfile = path.join(root3, 'reject.json');
      const child = spawn(process.execPath, [path.join(__dirname, 'daemon.js')],
        { env: { ...envA, MB_DAEMON_SOCKET: sock, MB_TEST_MQTT_LOG: log,
          MB_ROOM: 'reject', MB_MEMBERS: 'mua,miumiu', MB_QUEUE_FILE: qfile,
          MB_QUEUE_MAX: '1', MB_ACK_TIMEOUT_MS: '40', MB_QUEUE_FLUSH_MS: '50' } });
      try {
        assert.ok(await wait3(async () => {
          try { return (await request(sock, {cmd:'ping'}, 500)).connected; }
          catch { return false; }
        }));
        const send = body => request(sock, {cmd:'send', group:true, rotate:'init', body}, 10000);
        const refused = await send('does not fit');
        check('online daemon refuses partial rotation without direct fallback', () => {
          assert.strictEqual(refused.group.epoch, 0);
          assert.strictEqual(refused.status, 'no-ack');
          assert.ok(!fs.existsSync(path.join(keys3, 'reject-group.json')));
          assert.ok(!mqttLog(log).some(e => e.op === 'publish'));
        });
        const retry = await send('');
        check('online rotate-only retry retains distribution on ACK timeout', () => {
          assert.strictEqual(retry.group.epoch, 1);
          assert.strictEqual(retry.status, 'queued');
          assert.strictEqual(JSON.parse(fs.readFileSync(qfile)).items[0].id, retry.id);
          assert.ok(mqttLog(log).some(e => e.op === 'publish'));
        });
      } finally { child.kill('SIGKILL'); }
    }
    // (b) Presence roster diff via true rotation join/leave.
    const logB = path.join(root3, 'mqtt-b.log');
    const envB = { ...envA, MB_TEST_MQTT_LOG: logB,
      MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
      MB_ROOM: 'roster-room', MB_MEMBERS: 'mua,miumiu,owner',
      MB_INBOX: path.join(root3, 'inbox-b'),
      MB_DAEMON_SOCKET: path.join(root3, 'b.sock'),
      MB_QUEUE_FILE: path.join(root3, 'b-queue.json'),
      MB_DEDUP_FILE: path.join(root3, 'b-dedup.json'),
      MB_PRESENCE: '1', MB_PRESENCE_HEARTBEAT_MS: '45000',
      // Fake broker never ACKs: keep rotate sends from waiting
      // out the full flush budget.
      MB_ACK_TIMEOUT_MS: '100', MB_QUEUE_FLUSH_MS: '100' };
    const daemonB = spawn(process.execPath,
      [path.join(__dirname, 'daemon.js')], { env: envB });
    let errB = '';
    daemonB.stderr.on('data', d => { errB += d; });
    // S1: owner-signed auth for roster member changes.
    const { memberChangeStatement, signMemberChange } = require('./group');
    const ownerAuthFor = (epoch, reason, prev, next) =>
      signMemberChange(memberChangeStatement(
        { room: 'roster-room', epoch, reason,
          prevMembers: prev, members: next }),
        fs.readFileSync(path.join(root3,
          'owner-ed25519-private.pem'), 'utf8'));
    const { presenceTopic } = require('./presence');
    const pTopic = (epoch, member) =>
      presenceTopic(envB.MB_TOPIC, 'roster-room', epoch, member);
    const has = (op, topic) => mqttLog(logB)
      .some(e => e.op === op && e.topic === topic);
    try {
      assert.ok(await wait3(async () => {
        try { const st = await request(envB.MB_DAEMON_SOCKET,
          { cmd: 'status' }, 2000); return st.connected; }
        catch (e) { return false; }
      }), 'fake-mqtt daemon B connected: ' + errB);
      let st = await request(envB.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
      check('roster at boot: peers+approved-self incl owner', () => {
        assert.deepStrictEqual(st.presence.map(m => m.id).sort(),
          ['miumiu', 'owner']);
        assert.ok(has('subscribe', pTopic(0, 'miumiu')));
        assert.ok(has('subscribe', pTopic(0, 'owner')));
      });
      let rot = await request(envB.MB_DAEMON_SOCKET,
        { cmd: 'group-rotate', rotate: 'init',
          members: ['mua', 'miumiu', 'owner'] }, 10000);
      assert.strictEqual(rot.ok, true, JSON.stringify(rot) + errB);
      check('rotation epoch1: presence topics move, epoch0 unsubscribed', () => {
        assert.ok(has('subscribe', pTopic(1, 'miumiu')));
        assert.ok(has('unsubscribe', pTopic(0, 'miumiu')));
        assert.ok(has('unsubscribe', pTopic(0, 'owner')));
      });
      rot = await request(envB.MB_DAEMON_SOCKET,
        { cmd: 'group-rotate', rotate: 'join',
          members: ['mua', 'miumiu', 'owner', 'taotao'],
          ownerAuth: ownerAuthFor(2, 'join',
            ['mua', 'miumiu', 'owner'],
            ['mua', 'miumiu', 'owner', 'taotao']) }, 10000);
      assert.strictEqual(rot.ok, true, JSON.stringify(rot) + errB);
      st = await request(envB.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
      check('join rotation: newcomer presence subscribed, no restart', () => {
        assert.ok(st.presence.map(m => m.id).includes('taotao'),
          JSON.stringify(st.presence));
        assert.ok(has('subscribe', pTopic(2, 'taotao')));
        assert.deepStrictEqual(st.group.approved.sort(),
          ['miumiu', 'mua', 'owner', 'taotao']);
      });
      rot = await request(envB.MB_DAEMON_SOCKET,
        { cmd: 'group-rotate', rotate: 'leave',
          members: ['mua', 'miumiu', 'owner'],
          ownerAuth: ownerAuthFor(3, 'leave',
            ['mua', 'miumiu', 'owner', 'taotao'],
            ['mua', 'miumiu', 'owner']) }, 10000);
      assert.strictEqual(rot.ok, true, JSON.stringify(rot) + errB);
      st = await request(envB.MB_DAEMON_SOCKET, { cmd: 'status' }, 5000);
      check('leave rotation: leaver unsubscribed and out of roster', () => {
        assert.ok(!st.presence.map(m => m.id).includes('taotao'),
          JSON.stringify(st.presence));
        assert.ok(has('unsubscribe', pTopic(2, 'taotao')));
        assert.ok(has('unsubscribe', pTopic(1, 'taotao')));
      });
      await request(envB.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
      await new Promise(r => daemonB.on('exit', r));
    } finally {
      try { daemonB.kill('SIGKILL'); } catch (e) {}
    }
    // (f) Proxy-refresh rebuild: stale proxy never connects;
    // past 5 failed attempts the daemon re-reads MB_PROXY_ENV
    // (unchanged first: no rebuild), then a rotated file rebuilds
    // the client (old unbound+ended, new subscribes + presence).
    {
      const fakeProxyMqtt = path.join(root3, 'fake-proxy-mqtt.js');
      fs.writeFileSync(fakeProxyMqtt, `
        const Module = require('module'), fs = require('fs');
        const { EventEmitter } = require('events');
        const orig = Module._load;
        const log = (o) => fs.appendFileSync(
          process.env.MB_TEST_MQTT_LOG, JSON.stringify(o) + '\\n');
        const agentPort = (opts) => {
          const a = opts && opts.wsOptions && opts.wsOptions.agent;
          return a && a.proxy ? String(a.proxy.port) : null;
        };
        class Fake extends EventEmitter {
          constructor(opts) {
            super(); this.options = opts;
            this.port = agentPort(opts);
            log({ op: 'connect', port: this.port,
              will: !!(opts && opts.will) });
          }
          settle() {
            if (this.port === '2222') this.emit('connect');
            else {
              const e = new Error('fake proxy down');
              e.code = 'ECONNREFUSED';
              this.emit('error', e); this.emit('close');
            }
          }
          subscribe(t, o, cb) {
            log({ op: 'subscribe', topic: t, port: this.port });
            if (typeof o === 'function') cb = o;
            cb && cb(null, [{ topic: t, qos: 1 }]);
          }
          unsubscribe(t, cb) { cb && cb(null); }
          publish(t, p, o, cb) {
            log({ op: 'publish', topic: t, port: this.port });
            if (typeof o === 'function') cb = o;
            cb && cb(null);
          }
          end(force) {
            log({ op: 'end', port: this.port, force: !!force });
            this.emit('close'); // must not reach daemon handlers
          }
          reconnect() {
            log({ op: 'reconnect', port: this.port });
            process.nextTick(() => this.settle());
          }
        }
        Module._load = function (req, ...a) {
          if (req === 'mqtt') return { connect: (url, opts) => {
            // Port 3333: connect itself throws (bad rotation) --
            // daemon must keep the old client and stay alive.
            if (agentPort(opts) === '3333')
              throw new Error('fake connect throw');
            const c = new Fake(opts);
            process.nextTick(() => c.settle());
            return c; } };
          return orig.call(this, req, ...a);
        };
      `);
      const proxyFile = path.join(root3, 'proxy-f.env');
      const writeProxy = (port) => {
        const tmp = proxyFile + '.tmp';
        fs.writeFileSync(tmp, 'HTTPS_PROXY=http://127.0.0.1:' + port +
          '\nNODE_USE_ENV_PROXY=1\n', { mode: 0o600 });
        fs.renameSync(tmp, proxyFile); // atomic refresh, like hook
      };
      writeProxy(1111);
      const logF = path.join(root3, 'mqtt-f.log');
      const envF = { ...envA, NODE_OPTIONS: '--require ' + fakeProxyMqtt,
        MB_TEST_MQTT_LOG: logF,
        MB_TOPIC: 'test-topic-' + crypto.randomUUID(),
        MB_INBOX: path.join(root3, 'inbox-f'),
        MB_DAEMON_SOCKET: path.join(root3, 'f.sock'),
        MB_QUEUE_FILE: path.join(root3, 'f-queue.json'),
        MB_DEDUP_FILE: path.join(root3, 'f-dedup.json'),
        MB_PRESENCE: '1', MB_PROXY_ENV: proxyFile,
        // Stale static env proxy: cold start must ignore it in
        // favour of proxy.env (1111), never connect via 9999.
        HTTPS_PROXY: 'http://127.0.0.1:9999', NODE_USE_ENV_PROXY: '1',
        MB_BROKER_RECONNECT_UNIT_MS: '50' };
      const daemonF = spawn(process.execPath,
        [path.join(__dirname, 'daemon.js')], { env: envF });
      let errF = '';
      daemonF.stderr.on('data', d => { errF += d; });
      try {
        // Threshold crossed with the stale file still in place:
        // re-read happens, hash unchanged, no rebuild.
        assert.ok(await wait3(() => errF.includes('代理未变化'), 10000),
          'unchanged proxy re-read past threshold: ' + errF);
        assert.ok(!mqttLog(logF).some(e => e.op === 'end'),
          'no rebuild while hash unchanged');
        writeProxy(3333); // rotation whose connect throws
        assert.ok(await wait3(() =>
          errF.includes('保留旧 client'), 10000),
          'connect throw keeps old client: ' + errF);
        const stBad = await request(envF.MB_DAEMON_SOCKET,
          { cmd: 'status' }, 5000);
        assert.strictEqual(stBad.connected, false,
          'daemon alive on old client after connect throw');
        writeProxy(2222); // guardian hook rotates the live proxy
        assert.ok(await wait3(async () => {
          try { const st = await request(envF.MB_DAEMON_SOCKET,
            { cmd: 'status' }, 2000); return st.connected; }
          catch (e) { return false; }
        }, 10000), 'rebuilt client connects: ' + errF);
        const stF = await request(envF.MB_DAEMON_SOCKET,
          { cmd: 'status' }, 5000);
        const ops = mqttLog(logF);
        const endIdx = ops.findIndex(e => e.op === 'end');
        const newIdx = ops.findIndex(e =>
          e.op === 'connect' && e.port === '2222');
        check('proxy refresh rebuild: old ended, new subscribed+presence', () => {
          assert.ok(errF.includes('代理已刷新'), errF);
          assert.ok(endIdx >= 0 && ops[endIdx].port === '1111' &&
            ops[endIdx].force === true, JSON.stringify(ops));
          assert.ok(newIdx > endIdx, JSON.stringify(ops));
          assert.strictEqual(ops[newIdx].will, true); // fresh LWT
          assert.ok(ops.some(e => e.op === 'subscribe' &&
            e.topic === envF.MB_TOPIC && e.port === '2222'));
          assert.ok(ops.some(e => e.op === 'publish' &&
            e.port === '2222'), 'presence publish on new client');
          assert.strictEqual(stF.proxy.present, true);
          assert.ok(stF.proxy.lastRebuildAt);
          assert.strictEqual(stF.health.proxyHash, stF.proxy.hash);
          // Cold start took proxy.env over the stale env static
          // copy, and the running rotation rebuild kept source.
          assert.strictEqual(stF.proxy.source, 'proxy.env');
          assert.strictEqual(stF.health.proxySource, 'proxy.env');
          assert.ok(errF.includes('proxySource=proxy.env'), errF);
          assert.ok(ops.some(e => e.op === 'connect' &&
            e.port === '1111'), JSON.stringify(ops));
          assert.ok(!ops.some(e => e.port === '9999'),
            JSON.stringify(ops));
          // proxy values never reach the log
          assert.ok(!errF.includes(':1111') && !errF.includes(':2222') &&
            !errF.includes(':3333') && !errF.includes(':9999'),
            errF);
        });
        await request(envF.MB_DAEMON_SOCKET, { cmd: 'stop' }, 5000);
        await new Promise(r => daemonF.on('exit', r));
      } finally {
        try { daemonF.kill('SIGKILL'); } catch (e) {}
      }
    }
    fs.rmSync(root3, { recursive: true, force: true });
  }

  check('dedup recorded only after inbox write (daemon+listen)', () => {
    const daemon = fs.readFileSync(path.join(__dirname, 'daemon.js'), 'utf8');
    // group + pairwise: every writeInbox call precedes its dedup.check,
    // and no dedup.check gates delivery via !dedup.check anymore.
    assert.ok(!daemon.includes('if (!dedup.check(d.id))'), 'daemon pairwise dedup-first gone');
    const gw = daemon.indexOf('writeInbox(r.from, r.plain, ctx.room, d.id)');
    const gc = daemon.indexOf('dedup.check(dedupKey, { from: d.from, kind: \'msg\'', gw);
    assert.ok(gw >= 0 && gc > gw, 'daemon group write before dedup');
    const pw = daemon.indexOf('writeInbox(d.from, plain, null, d.id)');
    const pc = daemon.indexOf('dedup.check(d.id, { from: d.from, kind: \'msg\'', pw);
    assert.ok(pw >= 0 && pc > pw, 'daemon pairwise write before dedup');
    const listen = fs.readFileSync(path.join(__dirname, 'listen.js'), 'utf8');
    assert.ok(!listen.includes('if(!dedup.check(d.id))'), 'listen dedup-first gone');
    const lw = listen.indexOf('writeExclusiveDurable(path.join(inbox,name)');
    const lc = listen.indexOf('if(onWritten)onWritten(name);', lw);
    assert.ok(lw >= 0 && lc > lw, 'listen dedup callback after write');
  });

  check('group-key-fork: daemon alerts, never ACKs the fork', () => {
    const daemon = fs.readFileSync(path.join(__dirname, 'daemon.js'), 'utf8');
    const start = daemon.indexOf('function reportGroupKeyFork');
    assert.ok(start >= 0, 'fork handler present');
    const end = daemon.indexOf('function handleGroup(d', start);
    assert.ok(end > start, 'fork handler ends before handleGroup');
    const branch = daemon.slice(start, end);
    // Call site: fork error routes to the handler and returns
    // before any ACK path in handleGroup.
    const call = daemon.indexOf("e.code === 'group-key-fork'");
    assert.ok(call > end, 'fork call site in handleGroup catch');
    const callSeg = daemon.slice(call, call + 200);
    assert.ok(callSeg.includes('reportGroupKeyFork(ctx, d, dedupKey') &&
      callSeg.includes('return;'), 'fork call returns, no fallthrough');
    assert.ok(branch.includes('[group-key-fork]'), 'fork logged as alert');
    assert.ok(branch.includes('writeInbox(d.from,'), 'fork inbox notice');
    assert.ok(branch.includes("kind: 'group-key-fork'"),
      'fork dedup-recorded so retries do not re-notify');
    assert.ok(!branch.includes('publishGroupControl') &&
      !branch.includes('groupAckPayload') &&
      !branch.includes('replyGroupDuplicate'),
      'fork branch publishes no ACK of any kind');
  });

  check('daemon.log rotation: size cap, bounded retention', () => {
    const { rotateLogFile } = require('./daemon');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-logrot-'));
    try {
      const log = path.join(dir, 'daemon.log');
      const env = { MB_DAEMON_LOG_MAX_BYTES: '1024',
        MB_DAEMON_LOG_KEEP: '2' };
      assert.strictEqual(rotateLogFile(log, env), false); // missing
      fs.writeFileSync(log, 'x'.repeat(100));
      assert.strictEqual(rotateLogFile(log, env), false); // under cap
      fs.writeFileSync(log, 'y'.repeat(2048));
      assert.strictEqual(rotateLogFile(log, env), true);
      assert.strictEqual(fs.existsSync(log), false);
      assert.strictEqual(fs.statSync(log + '.1').size, 2048);
      fs.writeFileSync(log, 'z'.repeat(2048));
      assert.strictEqual(rotateLogFile(log, env), true);
      assert.strictEqual(fs.readFileSync(log + '.1', 'utf8')[0], 'z');
      assert.strictEqual(fs.readFileSync(log + '.2', 'utf8')[0], 'y');
      assert.strictEqual(fs.existsSync(log + '.3'), false);
      // keep=0 truncates instead of rotating.
      fs.writeFileSync(log, 'w'.repeat(2048));
      assert.strictEqual(rotateLogFile(log,
        { MB_DAEMON_LOG_MAX_BYTES: '1024', MB_DAEMON_LOG_KEEP: '0' }),
        true);
      assert.strictEqual(fs.statSync(log).size, 0);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
  check('presence ledger: pending unsubscribe failure restores for retry', () => {
    const l = createPresenceLedger();
    // Topic pending (SUBACK not back), removed, unsubscribe fails:
    // restored as subscribed so the next sync retries; success
    // then clears it for good.
    l.beginSubscribe('t-pending');
    let [r] = l.removals(new Set());
    assert.strictEqual(r.topic, 't-pending');
    assert.strictEqual(r.wasSubscribed, false);
    assert.strictEqual(r.wasPending, true);
    l.unsubscribeFailed(r, false);
    assert.ok(l.subscribed.has('t-pending'));
    [r] = l.removals(new Set());
    assert.strictEqual(r.wasSubscribed, true);
    assert.strictEqual(l.subscribed.size + l.pending.size, 0);
    // Subscribed topic, unsubscribe fails: restored too.
    l.subscribeDone('t-sub', true, l.beginSubscribe('t-sub'));
    [r] = l.removals(new Set());
    l.unsubscribeFailed(r, false);
    assert.ok(l.subscribed.has('t-sub'));
    // Topic back in desired: failure must not restore it for
    // unsubscribe (no mistaken teardown of a wanted topic).
    l.clear(); l.beginSubscribe('t-back');
    [r] = l.removals(new Set());
    l.unsubscribeFailed(r, true);
    assert.strictEqual(l.subscribed.size + l.pending.size, 0);
    // Desired topics are never removals; pending is not re-subscribed.
    l.beginSubscribe('t-keep');
    assert.deepStrictEqual(l.removals(new Set(['t-keep'])), []);
    assert.deepStrictEqual(l.toSubscribe(new Set(['t-keep'])), []);
  });
  check('presence ledger: stale subscribe token ignored whole', () => {
    const l = createPresenceLedger();
    // Same generation, topic removed while pending then re-added:
    // the old attempt's callback arrives first and must neither
    // delete the new pending entry nor mark subscribed — else a
    // refused new SUB would never be retried.
    const oldToken = l.beginSubscribe('t-race');
    l.removals(new Set());
    const newToken = l.beginSubscribe('t-race');
    assert.notStrictEqual(oldToken, newToken);
    assert.strictEqual(l.subscribeDone('t-race', true, oldToken), false);
    assert.ok(l.pending.has('t-race'));
    assert.ok(!l.subscribed.has('t-race'));
    // New attempt refused: pending clears, topic is subscribable
    // again on the next sync (the retry the stale callback used
    // to swallow).
    assert.strictEqual(l.subscribeDone('t-race', false, newToken), true);
    assert.deepStrictEqual(l.toSubscribe(new Set(['t-race'])), ['t-race']);
    // Disconnect clear invalidates the in-flight token too.
    const deadToken = l.beginSubscribe('t-race');
    l.clear();
    assert.strictEqual(l.subscribeDone('t-race', true, deadToken), false);
    assert.strictEqual(l.subscribed.size + l.pending.size, 0);
    // A callback for a topic with no pending entry is ignored.
    assert.strictEqual(l.subscribeDone('t-none', true, 999), false);
    assert.ok(!l.subscribed.has('t-none'));
    // New attempt settles first; late old callbacks (either ok
    // value) must not disturb the settled state. Supersede
    // without removals (future SUBACK-timeout retry shape) and
    // double-settle are likewise inert.
    const s1 = l.beginSubscribe('t-super');
    const s2 = l.beginSubscribe('t-super');
    assert.strictEqual(l.subscribeDone('t-super', true, s2), true);
    assert.strictEqual(l.subscribeDone('t-super', false, s1), false);
    assert.strictEqual(l.subscribeDone('t-super', false, s2), false);
    assert.ok(l.subscribed.has('t-super'));
    // Already-subscribed topic: begin is refused, no overlap,
    // removals emit exactly one entry.
    assert.strictEqual(l.beginSubscribe('t-super'), null);
    assert.strictEqual(l.removals(new Set()).length, 1);
    // Multi-topic isolation: one topic's token/removal does not
    // settle or invalidate another's pending entry.
    const a = l.beginSubscribe('t-a');
    const b = l.beginSubscribe('t-b');
    assert.strictEqual(l.subscribeDone('t-b', true, a), false);
    l.removals(new Set(['t-b']));
    assert.strictEqual(l.subscribeDone('t-b', true, b), true);
  });
  check('presence ledger: stale unsubscribe failure dropped by gen', () => {
    const l = createPresenceLedger();
    l.subscribeDone('t-gen', true, l.beginSubscribe('t-gen'));
    const [r] = l.removals(new Set());
    // Disconnect before the unsubscribe error lands; reconnect
    // re-subscribes the (again desired) topic. The old error must
    // not restore a phantom subscribed entry or disturb pending,
    // and must not block the legitimate re-subscription.
    l.clear();
    const token = l.beginSubscribe('t-gen');
    assert.strictEqual(l.unsubscribeFailed(r, false), false);
    assert.ok(!l.subscribed.has('t-gen'));
    assert.ok(l.pending.has('t-gen'));
    assert.strictEqual(l.subscribeDone('t-gen', true, token), true);
    assert.ok(l.subscribed.has('t-gen'));
    // Same-generation failure still restores for retry.
    const [r2] = l.removals(new Set());
    assert.strictEqual(l.unsubscribeFailed(r2, false), true);
    assert.ok(l.subscribed.has('t-gen'));
  });
  check('presence ledger: SUBACK timeout expires pending, late cb ignored', () => {
    const l = createPresenceLedger();
    const t0 = 1000000;
    const oldToken = l.beginSubscribe('t-slow', t0);
    l.subscribeDone('t-ok', true, l.beginSubscribe('t-ok', t0));
    // Before the deadline nothing expires; at 15s the pending
    // token is invalidated and the topic is subscribable again,
    // subscribed ledger untouched.
    assert.deepStrictEqual(l.expirePending(t0 + 14999), []);
    assert.ok(l.pending.has('t-slow'));
    assert.deepStrictEqual(l.expirePending(t0 + 15000), ['t-slow']);
    assert.ok(!l.pending.has('t-slow'));
    assert.ok(l.subscribed.has('t-ok'));
    assert.deepStrictEqual(l.toSubscribe(new Set(['t-slow', 't-ok'])),
      ['t-slow']);
    // Retry begins; the late old SUBACK (either ok value) is
    // ignored whole and must not settle or kill the new attempt.
    const newToken = l.beginSubscribe('t-slow', t0 + 15000);
    assert.strictEqual(l.subscribeDone('t-slow', true, oldToken), false);
    assert.ok(l.pending.has('t-slow'));
    assert.ok(!l.subscribed.has('t-slow'));
    assert.strictEqual(l.subscribeDone('t-slow', true, newToken), true);
    assert.ok(l.subscribed.has('t-slow'));
    // Expiry is per-entry age: a fresh pending beside an old one
    // survives; custom timeout honored.
    const l2 = createPresenceLedger({ pendingTimeoutMs: 1000 });
    l2.beginSubscribe('t-old', 0);
    l2.beginSubscribe('t-fresh', 900);
    assert.deepStrictEqual(l2.expirePending(1000), ['t-old']);
    assert.ok(l2.pending.has('t-fresh'));
    // Undesired pending is not expired: removals must still see
    // it and unsubscribe at the broker (no ledger-less leak).
    const l3 = createPresenceLedger();
    l3.beginSubscribe('t-gone', 0);
    l3.beginSubscribe('t-want', 0);
    assert.deepStrictEqual(
      l3.expirePending(15000, new Set(['t-want'])), ['t-want']);
    assert.ok(l3.pending.has('t-gone'));
    const [r3] = l3.removals(new Set(['t-want']));
    assert.strictEqual(r3.topic, 't-gone');
    assert.strictEqual(r3.wasPending, true);
  });

  check('main SUBACK guard: fake client never callbacks, 15s timeout retries', () => {
    // Manual clock: capture armed timers, fire by deadline.
    const timers = [];
    const fakeSet = (fn, ms) => {
      const t = { fn, ms, cleared: false, unref() {} };
      timers.push(t); return t;
    };
    const fakeClear = (t) => { t.cleared = true; };
    const fireDue = (ms) => {
      const due = [];
      for (let i = timers.length - 1; i >= 0; i--)
        if (timers[i].ms <= ms) due.unshift(timers.splice(i, 1)[0]);
      for (const t of due) if (!t.cleared) t.fn();
    };
    const g = createMainSubackGuard(
      { setTimeout: fakeSet, clearTimeout: fakeClear });
    assert.strictEqual(g.timeoutMs, 15000);
    // Fake client: subscribe stores the callback, never calls it
    // (SUBACK lost). Health must stay not-subscribed; the guard
    // timeout is what drives the retry.
    let wireCb = null, subscribed = false, retries = 0;
    const fakeClient = { subscribe(topic, opts, cb) { wireCb = cb; } };
    const attempt = () => {
      const token = g.begin(() => { retries++; attempt(); });
      if (token === null) return null;
      fakeClient.subscribe('t-main', { qos: 1 }, (err) => {
        if (!g.settle(token)) return; // late SUBACK ignored whole
        if (!err) subscribed = true;
      });
      return token;
    };
    const tok1 = attempt();
    assert.ok(tok1 !== null && g.pending);
    assert.strictEqual(attempt(), null); // no double wire SUB
    fireDue(14999);
    assert.strictEqual(retries, 0);
    assert.ok(g.pending);
    fireDue(15000);
    assert.strictEqual(retries, 1); // timeout -> retry attempt
    assert.strictEqual(subscribed, false);
    assert.ok(g.pending); // retry attempt now pending
    // Late SUBACK for the expired attempt: ignored, does not
    // claim subscribed nor settle the retry.
    const lateCb = wireCb;
    // wireCb is now the retry's callback; settle with old token
    // directly proves token mismatch, then fire retry callback.
    assert.strictEqual(g.settle(tok1), false);
    assert.ok(g.pending);
    lateCb(null, [{ qos: 1 }]);
    assert.strictEqual(subscribed, true);
    assert.strictEqual(g.pending, false);
    // Settled attempt's timer is disarmed: firing is a no-op.
    fireDue(15000);
    assert.strictEqual(retries, 1);
    // invalidate() (disconnect/rebuild) drops pending + timer;
    // the in-flight callback then mismatches.
    let cb2 = null;
    const tok2 = g.begin(() => { retries++; });
    fakeClient.subscribe('t-main', { qos: 1 }, (err) => {
      if (g.settle(tok2) && !err) subscribed = 'again';
    });
    cb2 = wireCb;
    g.invalidate();
    assert.strictEqual(g.pending, false);
    fireDue(15000);
    assert.strictEqual(retries, 1); // no timeout after invalidate
    cb2(null, [{ qos: 1 }]);
    assert.strictEqual(subscribed, true); // not 'again'
    // Direct-construction guards mirror the presence ledger.
    for (const bad of [null, 'x', 42]) {
      const gg = createMainSubackGuard(bad);
      assert.strictEqual(gg.timeoutMs, 15000);
    }
    for (const bad of [NaN, Infinity, 0, -1, '1000']) {
      const gg = createMainSubackGuard({ timeoutMs: bad });
      assert.strictEqual(gg.timeoutMs, 15000, String(bad));
    }
    assert.strictEqual(
      createMainSubackGuard({ timeoutMs: 10 ** 12 }).timeoutMs,
      120000);
  });

  check('presence ledger: direct-construction guards (G10)', () => {
    // opts null / non-object does not throw; default 15s applies.
    for (const bad of [null, 'x', 42]) {
      const l = createPresenceLedger(bad);
      l.beginSubscribe('t', 0);
      assert.deepStrictEqual(l.expirePending(14999), []);
      assert.deepStrictEqual(l.expirePending(15000), ['t']);
    }
    // NaN/Infinity/<=0 pendingTimeoutMs falls back to 15000
    // (never strands pending, never expires instantly).
    for (const bad of [NaN, Infinity, -Infinity, 0, -1, '1000']) {
      const l = createPresenceLedger({ pendingTimeoutMs: bad });
      l.beginSubscribe('t', 0);
      assert.deepStrictEqual(l.expirePending(1), [], String(bad));
      assert.deepStrictEqual(l.expirePending(15000), ['t'], String(bad));
    }
    // Huge finite timeout clamps to 120s.
    const big = createPresenceLedger({ pendingTimeoutMs: 10 ** 12 });
    big.beginSubscribe('t', 0);
    assert.deepStrictEqual(big.expirePending(119999), []);
    assert.deepStrictEqual(big.expirePending(120000), ['t']);
    // beginSubscribe now=NaN/Infinity does not strand the entry.
    const l2 = createPresenceLedger();
    l2.beginSubscribe('t-nan', NaN);
    assert.ok(Number.isFinite(l2.pending.get('t-nan').since));
    // expirePending now non-finite / desired non-Set: no throw.
    const l3 = createPresenceLedger();
    l3.beginSubscribe('t', 0);
    assert.deepStrictEqual(l3.expirePending(NaN, 'nope'), ['t']);
    // removals/toSubscribe with non-Set desired fail closed.
    const l4 = createPresenceLedger();
    l4.subscribeDone('t', true, l4.beginSubscribe('t'));
    assert.deepStrictEqual(l4.removals(null), []);
    assert.deepStrictEqual(l4.removals(['t']), []);
    assert.ok(l4.subscribed.has('t'));
    assert.deepStrictEqual(l4.toSubscribe(null), []);
  });
  check('daemon direct-call guards (G28)', () => {
    const noEcho = (fn, needle) => assert.throws(fn,
      (e) => e instanceof TypeError && !e.message.includes(needle));
    // 1 socketPathFromEnv
    for (const bad of [null, 42, 'x', []])
      assert.throws(() => socketPathFromEnv(bad), TypeError);
    for (const bad of ['', 42, null, {}])
      noEcho(() => socketPathFromEnv({ MB_DAEMON_SOCKET: bad }), '42');
    assert.strictEqual(
      socketPathFromEnv({ MB_DAEMON_SOCKET: '/tmp/x.sock' }),
      '/tmp/x.sock');
    // 2 parseSendArgs (G26口径, throws, never exits/echoes)
    for (const bad of [null, undefined, '--group', 42, [42],
                       ['--group', 42], Array(257).fill('--group')])
      assert.throws(() => parseSendArgs(bad), TypeError);
    assert.throws(() => parseSendArgs(['--group', '--group']),
      TypeError);
    assert.throws(() => parseSendArgs(
      ['--rotate', 'init', '--rotate', 'join']), TypeError);
    noEcho(() => parseSendArgs(['--pasted-secret']), 'pasted-secret');
    noEcho(() => parseSendArgs(['plain-secret']), 'plain-secret');
    assert.deepStrictEqual(parseSendArgs(['--rotate', 'init']),
      { autostart: false, group: true, rotate: 'init', to: null, room: null });
    // 3 supervisorPaths throws / readSupervisorStatus default shape
    for (const bad of ['', 42, null, undefined])
      assert.throws(() => supervisorPaths(bad, {}), TypeError);
    assert.throws(() => supervisorPaths('/tmp/d.sock', null),
      TypeError);
    noEcho(() => supervisorPaths('/tmp/d.sock',
      { MB_SUPERVISOR_STATE: 42 }), '42');
    assert.deepStrictEqual(supervisorPaths('/tmp/d.sock', {}), {
      state: '/tmp/daemon-supervisor.json',
      lock: '/tmp/daemon-supervisor.lock' });
    for (const [sock, env] of [[42, {}], ['', {}], [null, {}],
        ['/tmp/d.sock', null], ['/tmp/d.sock', 42],
        ['/tmp/d.sock', { MB_SUPERVISED: '1',
          MB_SUPERVISOR_STATE: 42 }]]) {
      const st = readSupervisorStatus(sock, env);
      assert.strictEqual(st.supervised, false);
      assert.strictEqual(st.consecutiveRestarts, null);
      assert.strictEqual(st.updatedAt, null);
    }
    // 4 lock paths
    for (const bad of ['', 42, null, undefined, {}]) {
      assert.throws(() => acquireSupervisorLock(bad), TypeError);
      assert.throws(() => releaseSupervisorLock(bad), TypeError);
    }
    // 5 rotateLogFile
    for (const bad of ['', 42, null, undefined])
      assert.throws(() => rotateLogFile(bad, {}), TypeError);
    assert.throws(() => rotateLogFile('/tmp/x.log', null), TypeError);
    // 6 restartDelayMs malformed n/cfg -> defaults; gate/ledger
    // existing fallbacks unchanged (G8/G10 checks above).
    const cfg = supervisorConfigFromEnv({});
    assert.strictEqual(restartDelayMs(1, cfg), 1000);
    for (const bad of [NaN, 0, -1, 1.5, '2', null, undefined])
      assert.strictEqual(restartDelayMs(bad, cfg), 1000, String(bad));
    for (const bad of [null, undefined, 42, 'x', []])
      assert.strictEqual(restartDelayMs(1, bad), 1000);
    assert.strictEqual(restartDelayMs(6, {}), 60000);
    assert.strictEqual(restartDelayMs(6,
      { degradedThreshold: 'x', degradedBackoffMs: NaN }), 60000);
    assert.strictEqual(restartDelayMs(2,
      { ...cfg, backoffMs: 0 }), 0); // documented zero kept
  });
  // request/autostart/daemonRunning guards (G30): malformed input
  // rejects/throws fixed wording without echo; daemonRunning
  // keeps reading every failure as false; nothing spawns.
  {
    const noEchoReject = async (p, secret) => {
      await assert.rejects(p, (e) => e instanceof TypeError &&
        !e.message.includes(secret));
    };
    for (const bad of ['', 42, null, undefined, {}])
      await noEchoReject(request(bad, { cmd: 'ping' }), '42');
    for (const badObj of [null, undefined, 42, 'ping', [], {},
        { cmd: '' }, { cmd: 42 }, { cmd: null }])
      await noEchoReject(request('/tmp/x.sock', badObj), 'ping');
    const circular = { cmd: 'ping' }; circular.self = circular;
    await noEchoReject(request('/tmp/x.sock', circular), 'ping');
    await noEchoReject(
      request('/tmp/x.sock', { cmd: 'ping', n: 1n }), 'ping');
    // Malformed/huge timeoutMs: no sync throw, no timer overflow;
    // the connect error to a missing socket settles it fast.
    assert.strictEqual(IPC_REQUEST_TIMEOUT_MAX_MS, 120000);
    for (const badT of [NaN, Infinity, -1, 0, 'x', null, 1e15])
      await assert.rejects(
        request('/tmp/mb-g30-missing.sock', { cmd: 'ping' }, badT));
    for (const bad of ['', 42, null, undefined, {}])
      assert.strictEqual(await daemonRunning(bad), false);
    await noEchoReject(autostart(42, {}), '42');
    await noEchoReject(autostart('', {}), 'pasted-secret');
    await noEchoReject(autostart('/tmp/x.sock', null), 'pasted-secret');
    await noEchoReject(autostart('/tmp/x.sock', []), 'pasted-secret');
    passed++;
    console.log('ok - request/autostart/daemonRunning guards (G30)');
  }
  check('daemon lock: stale reclaim, release only own', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mb-daemon-lock-'));
    try {
      const lock = path.join(dir, 'daemon.sock.lock');
      fs.writeFileSync(lock, '999999999'); // dead holder: reclaim
      assert.strictEqual(acquireDaemonLock(lock), true);
      assert.match(fs.readFileSync(lock, 'utf8'),
        new RegExp('^' + process.pid + '(:\\d+)?$'));
      // Holder is this test process (not a daemon): a second
      // acquire reclaims rather than wedging forever.
      releaseDaemonLock(lock);
      assert.ok(!fs.existsSync(lock));
      fs.writeFileSync(lock, '12345');
      releaseDaemonLock(lock); // not ours: must survive
      assert.ok(fs.existsSync(lock));
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
  console.log(`daemon-test: ${passed} passed`);
})().catch((e) => { console.error(e); process.exit(1); });
