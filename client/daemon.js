// muse-bridge long-connection daemon (pairwise + group room).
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
//   node client/daemon.js supervise  serve under the keep-online
//                                    guardian: restarts the daemon
//                                    after an unexpected exit (signal
//                                    or non-zero code) with 1/2/4/8/16s
//                                    backoff (cap 60s); after 5
//                                    consecutive restarts it enters
//                                    degraded slow-retry 60/120/300s
//                                    and NEVER permanently gives up.
//                                    The counter clears only after
//                                    brokerConnected+subscribed hold
//                                    120s. Broker reconnect (daemon
//                                    alive) is a separate 1/2/5/10/20/30s
//                                    ±20% jitter ladder and never
//                                    counts as crash-loop. A watchdog
//                                    restarts a daemon unhealthy for
//                                    MB_SUPERVISOR_WATCHDOG_MS (90s)
//                                    whose recovery attempts stopped
//                                    advancing (timer-frozen); a real
//                                    broker outage keeps attempts
//                                    advancing and never triggers it.
//                                    Every exit
//                                    and restart is logged/persisted
//                                    to daemon-supervisor.json. An IPC
//                                    `stop` (exit 0) is intentional and
//                                    never restarted. MB_SUPERVISOR=0
//                                    makes --autostart spawn directly.
//   node client/daemon.js ping       check a running daemon
//   node client/daemon.js status     JSON status (incl. lastPeerBinding
//                                    tri-state: null = no verified peer
//                                    payload yet this boot, true =
//                                    bound+decrypted, false = verified
//                                    but unbound/mismatched/expired)
//   node client/daemon.js stop       ask the daemon to exit
//   node client/daemon.js presence <state> [blockedReason]
//                                    set own presence via IPC
//   node client/daemon.js visibility on|off|status [peer]
//                                    owner-visibility switch / status
//   echo msg | node client/daemon.js send [--autostart]
//                                    send via daemon; prints
//                                    acked/queued/no-ack like send.js
//                                    (exit 0/4/4). --autostart spawns
//                                    a detached daemon first if none
//                                    is running (MB_DAEMON=0 disables).
// Env: same MB_* as send.js/listen.js, plus MB_DAEMON_SOCKET
// (default <state-dir>/daemon.sock, state dir = dirname(keys dir)).
// Proxy recovery: at cold start the daemon reads the proxy env
// file FIRST (MB_PROXY_ENV, default ~/.muse-bridge/proxy.env;
// only HTTPS_PROXY/https_proxy/NODE_USE_ENV_PROXY are parsed). A
// file carrying a proxy key (empty value = explicit clear) wins
// over a static HTTPS_PROXY in the env/unit EnvironmentFile; only
// a missing file or one with no proxy key falls back to the env.
// Startup logs source (proxy.env/env/none) + hash prefix only and
// health/status carry proxySource; values are never logged. If
// the broker stays disconnected >= 60s or 5 consecutive reconnect
// attempts fail, the daemon re-reads the file and, when the hash
// changed, rebuilds the client on the new proxy (single-flight,
// at most one rebuild per 5 minutes). Refreshing that file with
// the live proxy is the deployment guardian hook's job.
// Multi-peer pairwise: MB_PEERS=alice,bob allowlists inbound peers
// (verified by sender; ACK/read encrypted back to the sender);
// MB_PEER is the default send target, IPC send accepts {to}.
// Group room (MB_ROOM + MB_MEMBERS, PROTOCOL §8) runs alongside
// multi-peer pairwise on the same topic/connection: inbound group-key
// distributions are applied+persisted and group-ACKed, room messages
// are decrypted to the inbox with group ACK + read receipt, and IPC
// send {group:true, rotate?, members?} / group-rotate publish a
// rotation distribution (FIFO, write-ahead queued) and/or a room
// message. Members need not be pairwise peers (e.g. owner watch).
const fs = require('fs'), net = require('net'), os = require('os');
const path = require('path'), crypto = require('crypto');
const { StringDecoder } = require('string_decoder');
const { spawn } = require('child_process');
const keepalive = require('./keepalive');
const { envBool } = require('./env-int');
const { writeTmpExclusiveDurable, writeExclusiveDurable, warnUnlink,
  sweepStaleTmpDirs } =
  require('./atomic');

// Direct-call guards (batch G28): exported helpers validate shape
// at entry with fixed wording — malformed paths/values are never
// echoed (they may be pasted secrets) and never coerced.
const isEnvObj = (env) => !!env && typeof env === 'object' &&
  !Array.isArray(env);
const isNonEmptyStr = (v) => typeof v === 'string' && v.length > 0;

function socketPathFromEnv(env = process.env) {
  if (!isEnvObj(env)) throw new TypeError('env must be an object');
  if (env.MB_DAEMON_SOCKET !== undefined) {
    if (!isNonEmptyStr(env.MB_DAEMON_SOCKET))
      throw new TypeError('MB_DAEMON_SOCKET must be a non-empty string');
    return env.MB_DAEMON_SOCKET;
  }
  const { keysDirFromEnv } = require('./paths');
  return path.join(path.dirname(keysDirFromEnv(env)), 'daemon.sock');
}

// IPC is one newline-JSON line per connection. A legitimate request
// body is capped at 512K chars, so 4MiB on the wire covers worst-case
// UTF-8/JSON escaping while pinning per-connection buffer memory.
const IPC_MAX_BYTES = 4 * 1024 * 1024;
// Bounds the serialized send chain: pending count + queued body bytes.
// tryEnter returns a release fn, or null when full (caller refuses
// without enqueueing, so FIFO order of accepted sends is unchanged).
// Presence subscription ledger: subscribed set + pending map
// (SUBACK in flight, topic -> attempt token). A topic removed
// while pending may already be subscribed at the broker, so a
// failed unsubscribe must restore it to the ledger (as
// subscribed) or no later sync ever retries and the subscription
// leaks until disconnect. A topic back in the desired set is
// never restored for unsubscribe. Attempt tokens: a subscribe
// callback whose token no longer matches the pending entry is
// stale (topic removed and re-added, disconnect cleared the
// ledger, or a future SUBACK-timeout retry superseded it) and is
// ignored whole — it must neither delete the newer pending entry
// nor mark the topic subscribed, or a refused newer SUB would
// never be retried. Generation: clear() (disconnect) bumps it;
// removals stamp the generation they were issued in, and an
// unsubscribe failure from an older generation is dropped instead
// of restoring a phantom subscribed entry over a fresh
// re-subscription.
const SUBACK_TIMEOUT_MS = 15000;
function createPresenceLedger(opts = {}) {
  // Direct-construction guards (batch G10): a NaN/Infinity
  // pendingTimeoutMs would make expirePending's comparison forever
  // false and strand pending topics (the F1 failure), <=0 would
  // expire instantly. Non-object opts and non-finite/<=0 timeout
  // fall back to the 15s default; huge finite values clamp 120s.
  const o = opts && typeof opts === 'object' ? opts : {};
  const pendingTimeoutMs = (typeof o.pendingTimeoutMs === 'number' &&
      Number.isFinite(o.pendingTimeoutMs) && o.pendingTimeoutMs > 0)
    ? Math.min(o.pendingTimeoutMs, 120000) : SUBACK_TIMEOUT_MS;
  const subscribed = new Set();
  const pending = new Map(); // topic -> {token, since}
  let gen = 0, seq = 0;
  return {
    subscribed, pending,
    get gen() { return gen; },
    clear() { subscribed.clear(); pending.clear(); gen++; },
    toSubscribe(desired) {
      if (!(desired instanceof Set)) return [];
      return [...desired].filter(
        (t) => !subscribed.has(t) && !pending.has(t));
    },
    // Every beginSubscribe must pair with one wire SUB (or a
    // subscribeDone(false) on throw): superseding a pending entry
    // ignores the old callback, so an unpaired begin would strand
    // the topic pending with no callback ever settling it. The
    // SUBACK-timeout retry (batch F1) is expirePending +
    // beginSubscribe again plus a fresh SUB; the late old
    // callback mismatches and is ignored whole.
    beginSubscribe(t, now = Date.now()) {
      if (subscribed.has(t)) return null;
      const token = ++seq;
      // Non-finite now would strand the entry: expirePending's
      // age comparison against NaN/Infinity never fires.
      pending.set(t, { token,
        since: Number.isFinite(now) ? now : Date.now() });
      return token;
    },
    subscribeDone(t, ok, token) {
      const entry = pending.get(t);
      if (!entry || entry.token !== token) return false;
      pending.delete(t);
      if (ok) subscribed.add(t);
      return true;
    },
    // F1: a SUBACK that never arrives must not strand the topic
    // pending forever (toSubscribe would skip it on every sync).
    // Expire pending entries at/after the timeout: only the
    // pending token is invalidated — the subscribed ledger is
    // untouched — and the topic becomes subscribable again on
    // the same sync. Returns the expired topics.
    expirePending(now = Date.now(), desired = null) {
      if (!Number.isFinite(now)) now = Date.now();
      // Non-Set desired is treated as no desired filter (expire
      // by age only), never a throw that kills the sync loop.
      if (desired !== null && !(desired instanceof Set)) desired = null;
      const expired = [];
      for (const [t, entry] of pending)
        // Undesired pending is left for removals(): expiring it
        // here would erase the ledger entry removals needs to
        // unsubscribe at the broker, and the late SUBACK is
        // token-ignored — a ledger-less broker subscription
        // would leak until disconnect.
        if (desired && !desired.has(t)) continue;
        else if (now - entry.since >= pendingTimeoutMs) {
          pending.delete(t);
          expired.push(t);
        }
      return expired;
    },
    removals(desired) {
      // Fail closed: without a real desired Set we cannot know
      // what is unwanted, so remove nothing rather than throw
      // or tear down every subscription.
      if (!(desired instanceof Set)) return [];
      const out = [];
      for (const t of new Set([...subscribed, ...pending.keys()])) {
        if (desired.has(t)) continue;
        out.push({ topic: t, wasSubscribed: subscribed.delete(t),
                   wasPending: pending.delete(t), gen });
      }
      return out;
    },
    unsubscribeFailed(r, stillDesired) {
      // Same-generation double-cycle late error can spuriously
      // restore subscribed; the next sync re-unsubscribes, so it
      // self-heals without leaking or killing a desired topic.
      if (r.gen !== gen) return false;
      if ((r.wasSubscribed || r.wasPending) && !stillDesired)
        subscribed.add(r.topic);
      return true;
    },
  };
}

// Main-topic SUBACK guard: same attempt-token discipline as the
// presence ledger, for the single main subscription. A SUBACK
// that never arrives must not strand the daemon connected-but-
// unsubscribed forever: begin() arms a SUBACK_TIMEOUT_MS timer;
// on expiry the pending token is invalidated first (a late SUBACK
// then mismatches settle() and is ignored whole — it must neither
// claim subscribed nor kill the retry attempt), then onTimeout
// runs the caller's retry ladder. settle(token) is the wire
// callback claiming the attempt; invalidate() (disconnect /
// client rebuild / shutdown) drops the pending attempt and its
// timer so reconnect re-subscribes from scratch. begin() while
// an attempt is pending returns null: no double wire SUB.
// Timers are injectable for tests (fake client, manual clock).
function createMainSubackGuard(opts = {}) {
  const o = opts && typeof opts === 'object' ? opts : {};
  const timeoutMs = (typeof o.timeoutMs === 'number' &&
      Number.isFinite(o.timeoutMs) && o.timeoutMs > 0)
    ? Math.min(o.timeoutMs, 120000) : SUBACK_TIMEOUT_MS;
  const setT = typeof o.setTimeout === 'function'
    ? o.setTimeout : setTimeout;
  const clearT = typeof o.clearTimeout === 'function'
    ? o.clearTimeout : clearTimeout;
  let seq = 0, pendingToken = null, timer = null;
  const disarm = () => {
    if (timer !== null) { try { clearT(timer); } catch (e) {} }
    timer = null;
  };
  return {
    get pending() { return pendingToken !== null; },
    get timeoutMs() { return timeoutMs; },
    begin(onTimeout) {
      if (pendingToken !== null) return null;
      const token = ++seq;
      pendingToken = token;
      timer = setT(() => {
        if (pendingToken !== token) return; // settled/invalidated
        pendingToken = null; timer = null;
        if (typeof onTimeout === 'function') onTimeout(token);
      }, timeoutMs);
      if (timer && timer.unref) timer.unref();
      return token;
    },
    settle(token) {
      if (pendingToken === null || pendingToken !== token)
        return false;
      pendingToken = null; disarm();
      return true;
    },
    invalidate() { pendingToken = null; disarm(); seq++; },
  };
}

function createSendGate(maxPending, maxBytes) {
  // Direct-construction guards (批G8): NaN/Infinity bounds would make
  // both comparisons forever false (unbounded gate), and a NaN/negative
  // tryEnter(n) would poison or credit the byte account. Non-positive-
  // integer bounds fall back to defaults; huge finite bounds clamp.
  maxPending = (Number.isInteger(maxPending) && maxPending > 0)
    ? Math.min(maxPending, 10000) : 100;
  maxBytes = (Number.isInteger(maxBytes) && maxBytes > 0)
    ? Math.min(maxBytes, 256 * 1024 * 1024) : 16 * 1024 * 1024;
  let pending = 0, bytes = 0;
  return {
    tryEnter(n) {
      // n must be a non-negative integer (0 = empty body, kept);
      // anything else is refused via the normal full channel and
      // records nothing.
      if (!Number.isInteger(n) || n < 0) return null;
      if (pending >= maxPending || bytes + n > maxBytes) return null;
      pending += 1; bytes += n;
      let released = false;
      return () => { if (!released) { released = true; pending -= 1; bytes -= n; } };
    },
    snapshot() { return { pending, bytes, maxPending, maxBytes }; },
  };
}

// G50: SUBACK granted qos 128 is a broker refusal with err null.
// One口径 for the main topic and presence topics: refusal is a
// subscribe failure (retry ladder / ledger not-subscribed), never
// a subscribed claim. Hostile granted shapes read as not-refused
// only when no 128 is readable; err still decides failure.
function subackRefused(granted) {
  try {
    return !!(granted && granted[0] && granted[0].qos === 128);
  } catch (e) { return false; }
}

// G50: visibility IPC joins the send chain/gate at a fixed small
// byte charge (its wire event is metadata-sized; the charge only
// bounds pending count/bytes like any send, it is not a body).
const VISIBILITY_GATE_BYTES = 256;

// Serialized send chain over a send gate: enqueue returns
// {run, release} or null when the gate is full (nothing queued,
// FIFO of accepted work unchanged). The caller replies only
// after run settles and releases in a finally — the same
// completion semantics send always had, now shared by
// visibility so a toggle cannot overtake a queued send (or be
// overtaken by one) and flip ownerVisible mid-flight.
function createSendChain(gate) {
  if (!gate || typeof gate.tryEnter !== 'function')
    throw new TypeError('gate must provide tryEnter');
  let chain = Promise.resolve(), pendingFlush = null, flushing = false;
  function append(fn) {
    const run = chain.then(fn);
    chain = run.catch(() => {});
    return run;
  }
  return {
    enqueue(bytes, fn) {
      if (typeof fn !== 'function')
        throw new TypeError('send chain work must be a function');
      const release = gate.tryEnter(bytes);
      if (!release) return null;
      return { run: append(fn), release };
    },
    // Polls and reconnects share the FIFO with the entire IPC send,
    // including write-ahead enqueue. Otherwise two flushes can publish
    // the same id, or a background ACK can disappear from the IPC result.
    // Reserve one coalesced slot independent of the user send limit.
    enqueueFlush(fn) {
      if (typeof fn !== 'function')
        throw new TypeError('flush work must be a function');
      if (!pendingFlush) pendingFlush = append(async () => {
        pendingFlush = null;
        flushing = true;
        try { return await fn(); }
        finally { flushing = false; }
      });
      return pendingFlush;
    },
    get flushing() { return flushing || pendingFlush !== null; },
  };
}

// G50: supervisor health polls are serialized and stamped with
// the child generation they belong to. A poll slower than the
// interval (IPC timeout 800ms vs a 50ms-clamped poll) must not
// overlap the next, and a poll that started for a dead child
// must not touch state, feed the stable gate, or kill the new
// child: isCurrent() is re-checked after every await and again
// immediately before any kill.
function createHealthPollGuard() {
  let gen = 0, inFlight = false;
  return {
    nextGen() { return ++gen; },
    invalidate() { gen++; },
    isCurrent(g) { return g === gen; },
    async run(g, fn) {
      if (inFlight || g !== gen) return false;
      inFlight = true;
      try { await fn(() => g === gen); return true; }
      finally { inFlight = false; }
    },
  };
}

// G50: shutdown waits for the offline-presence publish callback
// (qos 1 PUBACK) up to a bounded timeout, then forces the exit
// anyway — a hung broker must not hang SIGTERM handling, and a
// fast callback must not pay the full timeout. Resolves
// 'callback' | 'timeout'; a synchronous throw from start()
// propagates to the caller. Double callbacks settle once.
const SHUTDOWN_PUBLISH_TIMEOUT_MS = 1000;
function publishWithTimeout(start, timeoutMs = SHUTDOWN_PUBLISH_TIMEOUT_MS) {
  if (typeof start !== 'function')
    return Promise.reject(new TypeError('publish start must be a function'));
  const timeout = Number.isFinite(timeoutMs) && timeoutMs > 0
    ? Math.min(timeoutMs, 30000) : SHUTDOWN_PUBLISH_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (how) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(how);
    };
    // Not unref'd: this timer is the bounded wait itself and
    // must keep the process alive until callback-or-timeout.
    const timer = setTimeout(() => done('timeout'), timeout);
    try { start(() => done('callback')); }
    catch (e) { if (!settled) { settled = true; clearTimeout(timer); reject(e); } }
  });
}

// G50: IPC connection bound + first-line deadline. Legitimate
// clients write their one line on connect; 30s is generous
// margin for a slow local client while a connection that never
// completes a first line (idle/partial) is destroyed alone —
// other connections and in-flight replies are untouched (the
// timer is cleared the moment the first line lands).
const IPC_MAX_CONNECTIONS = 64;
const IPC_FIRST_LINE_TIMEOUT_MS = 30000;
function createIpcConnectionLimiter(max = IPC_MAX_CONNECTIONS) {
  const limit = Number.isInteger(max) && max > 0
    ? Math.min(max, 10000) : IPC_MAX_CONNECTIONS;
  let active = 0;
  return {
    tryAcquire() {
      if (active >= limit) return null;
      active += 1;
      let released = false;
      return () => { if (!released) { released = true; active -= 1; } };
    },
    snapshot() { return { active, max: limit }; },
  };
}
function armFirstLineTimeout(sock, timeoutMs = IPC_FIRST_LINE_TIMEOUT_MS) {
  const timeout = Number.isFinite(timeoutMs) && timeoutMs > 0
    ? Math.min(timeoutMs, 300000) : IPC_FIRST_LINE_TIMEOUT_MS;
  const timer = setTimeout(() => {
    try { sock.destroy(); } catch (e) {}
  }, timeout);
  timer.unref && timer.unref();
  return () => clearTimeout(timer);
}

// G55: both IPC ends decode through a StringDecoder, never
// buf += chunk — a multi-byte UTF-8 sequence split across chunks
// must not silently corrupt into replacement characters.
// residual() is called at close/end: a non-empty return is an
// incomplete sequence the peer left behind, which both ends
// surface as a fixed error instead of silently dropping it.
// Calling residual() twice is safe (second call reads clean).
function createIpcDecoder() {
  const decoder = new StringDecoder('utf8');
  let ended = false;
  return {
    write: (chunk) => decoder.write(chunk),
    residual: () => {
      if (ended) return '';
      ended = true;
      return decoder.end();
    },
  };
}

// One newline-JSON request/response round trip to the daemon.
// Direct-call guards (batch G30): malformed socketPath/obj reject
// with fixed wording (never echo the value — it may be a pasted
// secret, and net.connect(42) would silently dial a TCP port);
// an unserializable obj rejects instead of throwing inside the
// connect handler; a malformed timeoutMs falls back to the 90 s
// default and a huge one clamps (setTimeout overflow would fire
// at 1 ms). daemonRunning keeps reading every failure as false.
const IPC_REQUEST_TIMEOUT_MAX_MS = 120000;
function request(socketPath, obj, timeoutMs = 90000) {
  if (!isNonEmptyStr(socketPath))
    return Promise.reject(
      new TypeError('socketPath must be a non-empty string'));
  let cmd;
  try {
    cmd = obj && typeof obj === 'object' && !Array.isArray(obj)
      ? obj.cmd : undefined;
  } catch (e) { cmd = undefined; } // hostile getter: fixed wording
  if (!isNonEmptyStr(cmd))
    return Promise.reject(new TypeError(
      'request obj must be an object with a non-empty string cmd'));
  let line;
  try {
    line = JSON.stringify(obj);
  } catch (e) {
    return Promise.reject(
      new TypeError('request obj must be JSON-serializable'));
  }
  const timeout = Number.isFinite(timeoutMs) && timeoutMs > 0
    ? Math.min(timeoutMs, IPC_REQUEST_TIMEOUT_MAX_MS) : 90000;
  return new Promise((resolve, reject) => {
    const sock = net.connect(socketPath);
    const decoder = createIpcDecoder();
    let buf = '', bufBytes = 0, settled = false;
    // G55: settlement is exactly once across the data / error /
    // end / close / timeout race, and every path clears the
    // timer. A peer that closes after a partial line (or with a
    // residual incomplete UTF-8 sequence) rejects at once with
    // fixed wording instead of hanging until the timeout.
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };
    const timer = setTimeout(() => {
      sock.destroy();
      settle(reject, new Error('daemon request timeout'));
    }, timeout);
    sock.on('connect', () => sock.write(line + '\n'));
    sock.on('data', (chunk) => {
      if (settled) return;
      bufBytes += chunk.length;
      if (bufBytes > IPC_MAX_BYTES) {
        sock.destroy();
        settle(reject, new Error('daemon response too large'));
        return;
      }
      buf += decoder.write(chunk);
      const i = buf.indexOf('\n');
      if (i < 0) return;
      sock.end();
      try { settle(resolve, JSON.parse(buf.slice(0, i))); }
      catch (e) { settle(reject, new Error('daemon bad response')); }
    });
    sock.on('error', (e) => settle(reject, e));
    const onClose = () => {
      if (settled) return;
      settle(reject, new Error(decoder.residual()
        ? 'daemon response incomplete utf-8'
        : 'daemon closed before response'));
    };
    sock.on('end', onClose);
    sock.on('close', onClose);
  });
}

async function daemonRunning(socketPath) {
  try {
    const r = await request(socketPath, { cmd: 'ping' }, 2000);
    return !!(r && r.ok);
  } catch (e) { return false; }
}

// Stale-socket clear race (PR-D 2026-12-23): ping-then-unlink is
// not enough — a new daemon can bind between the ping and the
// unlink, and a stat/stat ino check taken after that bind sees
// the NEW socket twice and deletes a live one. Order here is
// stat -> ping again -> stat: the ping must be the last liveness
// evidence before unlink, and the ino must be unchanged across
// it. A binder cannot create the path while the stale file
// exists, so an unchanged ino + silent ping means still stale.
// Returns 'absent' | 'alive' | 'changed' | 'cleared'; callers
// refuse to start on alive/changed instead of stealing the path.
async function clearStaleSocket(socketPath, deps = {}) {
  const statSync = deps.statSync || fs.statSync;
  const unlinkSync = deps.unlinkSync || fs.unlinkSync;
  const ping = deps.ping || daemonRunning;
  let before;
  try { before = statSync(socketPath); }
  catch (e) {
    if (e && e.code === 'ENOENT') return 'absent';
    throw e;
  }
  if (await ping(socketPath)) return 'alive';
  let again;
  try { again = statSync(socketPath); }
  catch (e) {
    if (e && e.code === 'ENOENT') return 'absent';
    throw e;
  }
  if (before.dev !== again.dev || before.ino !== again.ino)
    return 'changed';
  unlinkSync(socketPath);
  return 'cleared';
}

// Shutdown unlink race: stat-then-unlink can delete a successor's
// socket if it replaced the path between the two calls. Rename
// to a unique quarantine first (atomic), verify dev+ino there,
// and only then unlink the quarantine; a mismatch is renamed
// back untouched. No recorded identity = never listened = the
// file at the path is not ours to touch.
// Returns 'absent' | 'not-ours' | 'unlinked' | 'restored' |
// 'stranded' (mismatch and the path was reoccupied, so the moved
// file stays at the quarantine path for a human to inspect).
function unlinkOwnSocket(socketPath, identity, deps = {}) {
  if (!identity) return 'not-ours';
  const statSync = deps.statSync || fs.statSync;
  const renameSync = deps.renameSync || fs.renameSync;
  const unlinkSync = deps.unlinkSync || fs.unlinkSync;
  const existsSync = deps.existsSync || fs.existsSync;
  const quarantine = socketPath + '.stale-' + process.pid + '-' +
    Math.random().toString(36).slice(2, 10);
  try { renameSync(socketPath, quarantine); }
  catch (e) {
    if (e && e.code === 'ENOENT') return 'absent';
    throw e;
  }
  let st;
  try { st = statSync(quarantine); }
  catch (e) {
    if (e && e.code === 'ENOENT') return 'absent';
    throw e;
  }
  if (st.dev === identity.dev && st.ino === identity.ino) {
    unlinkSync(quarantine);
    return 'unlinked';
  }
  if (!existsSync(socketPath)) {
    renameSync(quarantine, socketPath);
    return 'restored';
  }
  return 'stranded';
}

// --- Supervisor (keep-online guardian) ---
// A detached daemon killed externally stays dead until the next
// --autostart; the supervisor is the missing parent. It records why
// the daemon exited and restarts it forever: 1/2/4/8/16s backoff
// (cap 60s), then degraded slow-retry 60/120/300s after 5
// consecutive restarts, with degraded+reason persisted and carried
// to the owner via presence — never a permanent gaveUp. The
// consecutive counter clears only when the daemon's own health
// (brokerConnected AND subscribed, polled over IPC) has held for
// MB_SUPERVISOR_STABLE_MS (default 120s); process uptime alone —
// e.g. alive through a long broker outage — does not clear it, and
// a broker outage itself never increments it (daemon stays alive,
// reconnecting on its own ladder).
const supervisorConfigFromEnv = keepalive.supervisorConfigFromEnv;
const restartDelayMs = keepalive.restartDelayMs;

function supervisorPaths(socketPath, env = process.env) {
  if (!isNonEmptyStr(socketPath))
    throw new TypeError('socketPath must be a non-empty string');
  if (!isEnvObj(env)) throw new TypeError('env must be an object');
  for (const name of ['MB_SUPERVISOR_STATE', 'MB_SUPERVISOR_LOCK']) {
    if (env[name] !== undefined && !isNonEmptyStr(env[name]))
      throw new TypeError(name + ' must be a non-empty string');
  }
  const dir = path.dirname(socketPath);
  return {
    state: env.MB_SUPERVISOR_STATE ||
      path.join(dir, 'daemon-supervisor.json'),
    lock: env.MB_SUPERVISOR_LOCK ||
      path.join(dir, 'daemon-supervisor.lock'),
  };
}

// Shared supervisor-state read for the three consumers (supervise
// counter seed, readSupervisorStatus, health seed). A missing file
// (ENOENT) is the normal first-run case and stays silent; a corrupt
// or unreadable file must NOT silently reset counters / drop status
// — the damage would be invisible — so warn with the path and error
// class only, never file content (parse errors can echo fragments).
// Never throws: every caller falls back to its zero/no-state default
// and keeps running. readSupervisorStatus runs on the presence
// heartbeat, so repeats of the same damage (mtime+size signature,
// per call site) log once; a clean load or ENOENT resets that, so
// fresh damage warns again (same pattern as visibility/groupwire).
const _supStateCorruptLogged = new Map(); // path|where -> signature
function readSupervisorStateFile(statePath, where, log = console.error) {
  const key = statePath + '|' + where;
  try {
    const st = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    if (st && typeof st === 'object' && !Array.isArray(st)) {
      _supStateCorruptLogged.delete(key);
      return st;
    }
    const e = new Error('unrecognized supervisor state shape');
    e.name = 'InvalidShapeError';
    throw e;
  } catch (e) {
    if (e.code === 'ENOENT') {
      _supStateCorruptLogged.delete(key);
      return null;
    }
    let stamp = '';
    try {
      const s = fs.statSync(statePath);
      stamp = s.mtimeMs + ':' + s.size;
    } catch (err) { /* stat failed too; error class still throttles */ }
    const sig = (e.code || e.name || 'corrupt') + '|' + stamp;
    if (_supStateCorruptLogged.get(key) !== sig) {
      _supStateCorruptLogged.set(key, sig);
      log('警告：supervisor 状态文件损坏/不可读（' + where + '，' +
        require('./err-label').brokerErrLabel(e) + '）(' + statePath +
        ')，按无状态/计数重置处理、不阻断运行，请人工检查；' +
        '日志不含文件内容');
    }
    return null;
  }
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (e) { return e.code === 'EPERM'; }
}

// Process start time (clock ticks since boot, /proc/<pid>/stat field
// 22). A lock records `pid:startTicks` so a stale lock whose pid was
// reused — even by another `daemon.js supervise` of a different
// state dir, which cmdline alone cannot tell apart (observed
// 2026-12-28 00:33 single-instance misjudgment) — is recognised as
// reused and reclaimed instead of blocking recovery forever.
// Returns null without /proc (macOS) or if the process vanished.
function procStartTicks(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  let stat;
  try { stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8'); }
  catch (e) { return null; }
  const close = stat.lastIndexOf(')');
  if (close < 0) return null;
  // Remainder starts at field 3 (state); starttime is field 22.
  const ticks = stat.slice(close + 2).split(' ')[19];
  return /^\d+$/.test(ticks || '') ? ticks : null;
}

function lockContent() {
  const ticks = procStartTicks(process.pid);
  return ticks ? process.pid + ':' + ticks : String(process.pid);
}

// Lock holder shape: legacy `pid`, current `pid:startTicks`.
// Anything else is unreadable (age-gated by the caller).
function parseLockHolder(content) {
  const m = /^(\d+)(?::(\d+))?\s*$/.exec(String(content));
  if (!m) return null;
  const pid = Number(m[1]);
  if (!Number.isInteger(pid) || pid <= 0) return null;
  return { pid, ticks: m[2] || null };
}

// True only if pid is alive AND actually a daemon supervisor. After a
// host restart the lock file survives but its pid may have been reused
// by an unrelated live process; pidAlive alone then blocks recovery
// forever (observed 2026-12-18: stale lock, manual clear needed). On
// Linux verify /proc/<pid>/cmdline is `daemon.js supervise`; a holder
// that is anything else (or a zombie with empty cmdline) is stale.
// Without /proc (macOS) fall back to pidAlive, the old behaviour.
function pidIsSupervisor(pid) {
  if (!pidAlive(pid)) return false;
  if (!fs.existsSync('/proc/self/cmdline')) return true;
  let args;
  try {
    args = fs.readFileSync('/proc/' + pid + '/cmdline', 'utf8')
      .split('\0').filter(Boolean);
  } catch (e) { return false; } // died between the two checks
  return args.some(a => path.basename(a) === 'daemon.js') &&
    args.includes('supervise');
}

// True only if pid is alive AND a daemon proper (daemon.js without
// the supervise verb). The daemon-layer single-instance lock uses
// this so a hand-started second daemon, or a second supervisor's
// child racing autostart, refuses instead of stealing the socket
// (observed 2026-12-23: manual relaunch + host autostart produced
// two daemon sets; the loser's exit unlinked the winner's socket).
function pidIsDaemon(pid) {
  if (!pidAlive(pid)) return false;
  if (!fs.existsSync('/proc/self/cmdline')) return true;
  let args;
  try {
    args = fs.readFileSync('/proc/' + pid + '/cmdline', 'utf8')
      .split('\0').filter(Boolean);
  } catch (e) { return false; }
  return args.some(a => path.basename(a) === 'daemon.js') &&
    !args.includes('supervise');
}

// A lock that cannot be unlinked stays behind and blocks the next
// start; ENOENT just means someone else already cleaned it, anything
// else must be diagnosable (path + error code, never lock contents).
function warnLockUnlink(lockPath, err, label = 'supervisor') {
  if (err && err.code !== 'ENOENT')
    console.error('[' + label + '] 锁文件 unlink 失败 (' + lockPath +
      ')：' + require('./err-label').brokerErrLabel(err));
}

// Returns true if this process holds the supervisor lock. A lock left
// by a dead supervisor (or a reused pid) is reclaimed; a live
// supervisor is respected so two --autostart races cannot spawn two
// daemons fighting over the socket.
function acquirePidLock(lockPath, isHolder, label) {
  if (!isNonEmptyStr(lockPath))
    throw new TypeError('lockPath must be a non-empty string');
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      try {
        // G55: loop until the whole pid is written and check
        // every return value — a short write must never leave a
        // truncated pid behind for another supervisor to parse
        // as a different (dead) holder and reclaim under us.
        // Zero/negative/over-long returns are a fixed failure;
        // the catch below cleans the lock up whole.
        const pidBuf = Buffer.from(lockContent());
        let written = 0;
        while (written < pidBuf.length) {
          const n = fs.writeSync(fd, pidBuf, written,
            pidBuf.length - written);
          if (!Number.isInteger(n) || n <= 0 ||
              n > pidBuf.length - written)
            throw Object.assign(
              new Error(label + ' lock pid write incomplete'),
              { code: 'EIO' });
          written += n;
        }
      }
      catch (e) { // no pid-less lock left behind
        try { fs.closeSync(fd); } catch {}
        try { fs.unlinkSync(lockPath); }
        catch (err) { warnLockUnlink(lockPath, err, label); }
        throw e;
      }
      // pid is in: close failure must not throw and strand the lock.
      try { fs.closeSync(fd); } catch {}
      return true;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      let holderRec = null, readErr = null;
      try { holderRec = parseLockHolder(fs.readFileSync(lockPath, 'utf8')); }
      catch (err) {
        if (err && err.code === 'ENOENT') continue; // lock just vanished
        readErr = err;
      }
      if (readErr || !holderRec) {
        // Unreadable/non-integer holder may be a live supervisor whose
        // pid is not written yet: never reclaim blind (two supervisors
        // would fight over the socket). One age gate for both: fresh
        // (<=30s) is held; older is crash residue and reclaimable, so
        // a persistent read error cannot wedge acquire forever.
        const cause = readErr
          ? require('./err-label').brokerErrLabel(readErr)
          : 'holder 非整数';
        let ageMs;
        try { ageMs = Date.now() - fs.statSync(lockPath).mtimeMs; }
        catch (err) {
          if (err && err.code === 'ENOENT') continue;
          console.error('[' + label + '] 锁 stat 失败 (' + lockPath +
            ')：' + require('./err-label').brokerErrLabel(err) +
            '，按有人持有不回收');
          return false;
        }
        if (!(ageMs > 30000)) {
          console.error('[' + label + '] 锁 holder 不可判读 (' + lockPath +
            ')：' + cause + '，锁龄未超 30s 不回收');
          return false;
        }
        console.error('[' + label + '] 锁 holder 不可判读 (' + lockPath +
          ')：' + cause + '，锁龄超 30s 回收陈旧锁');
        try { fs.unlinkSync(lockPath); }
        catch (err) { warnLockUnlink(lockPath, err, label); return false; }
        continue;
      }
      if (holderRec.pid === process.pid) return true;
      // Reused pid: same number, different process instance. The
      // recorded start ticks prove it even when the new process is
      // a same-name daemon.js supervise (cmdline cannot separate).
      const holderTicks = holderRec.ticks
        ? procStartTicks(holderRec.pid) : null;
      const reused = holderRec.ticks && holderTicks &&
        holderTicks !== holderRec.ticks;
      if (!reused && isHolder(holderRec.pid)) return false;
      // Stale reclaim: warn, then keep the bounded retry (attempt 2
      // re-checks; a lock that still cannot go returns false).
      try { fs.unlinkSync(lockPath); }
      catch (err) { warnLockUnlink(lockPath, err, label); }
    }
  }
  return false;
}

function releasePidLock(lockPath, label) {
  if (!isNonEmptyStr(lockPath))
    throw new TypeError('lockPath must be a non-empty string');
  let holderRec;
  try { holderRec = parseLockHolder(fs.readFileSync(lockPath, 'utf8')); }
  catch (e) { // ENOENT already gone; anything else leaves a lock behind
    // whose origin acquire-side age reclaim cannot explain: warn.
    if (e && e.code !== 'ENOENT')
      console.error('[' + label + '] 释放锁时 holder 读取失败 (' + lockPath +
        ')：' + require('./err-label').brokerErrLabel(e) + '，锁可能残留');
    return;
  }
  if (!holderRec || holderRec.pid !== process.pid) return;
  try { fs.unlinkSync(lockPath); }
  catch (e) { warnLockUnlink(lockPath, e, label); } // never throw on release
}

function acquireSupervisorLock(lockPath) {
  return acquirePidLock(lockPath, pidIsSupervisor, 'supervisor');
}
function acquireDaemonLock(lockPath) {
  return acquirePidLock(lockPath, pidIsDaemon, 'daemon');
}
function releaseSupervisorLock(lockPath) {
  return releasePidLock(lockPath, 'supervisor');
}
function releaseDaemonLock(lockPath) {
  return releasePidLock(lockPath, 'daemon');
}

async function supervise(env = process.env) {
  const socketPath = socketPathFromEnv(env);
  const cfg = supervisorConfigFromEnv(env);
  const paths = supervisorPaths(socketPath, env);
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  if (!acquireSupervisorLock(paths.lock)) {
    console.error('[supervisor] 已有 supervisor 在运行，不重复启动');
    return 0;
  }
  // Crash-leftover atomic tmp sweep (counts only, never names):
  // only the lock holder sweeps, best-effort, startup never blocked.
  // Whitelist: state dir + keys/ (ring/pub tmp), non-recursive.
  try {
    const stateDir = path.dirname(socketPath);
    const swept = sweepStaleTmpDirs(
      [stateDir, path.join(stateDir, 'keys')]);
    if (swept.removed > 0 || swept.errors > 0)
      console.error('[supervisor] 陈旧 atomic tmp 清扫 removed=' +
        swept.removed + ' kept=' + swept.kept +
        ' errors=' + swept.errors);
  } catch {}
  // Cumulative restart count survives supervisor restarts so the
  // on-disk record stays an honest history, not a per-run reset.
  let totalRestarts = 0, watchdogRestarts = 0;
  const prev = readSupervisorStateFile(paths.state, 'supervise 计数种子');
  if (prev) {
    if (Number.isInteger(prev.totalRestarts)) totalRestarts = prev.totalRestarts;
    if (Number.isInteger(prev.watchdogRestarts)) {
      watchdogRestarts = prev.watchdogRestarts;
    }
  }
  const state = { supervisorPid: process.pid, childPid: null,
    startedAt: new Date().toISOString(), codeVersion: codeVersion(),
    totalRestarts,
    consecutiveRestarts: 0, lastExit: null, nextRestartDelayMs: null,
    // gaveUp is legacy, always false: the guardian never gives up.
    gaveUp: false, degraded: false, degradedReason: null,
    health: null, healthySince: null,
    watchdogRestarts, lastWatchdog: null,
    intentionalStop: false, stopReason: null,
    config: cfg };
  const refreshDegraded = () => {
    state.degraded = keepalive.isDegraded(state.consecutiveRestarts, cfg);
    state.degradedReason = keepalive.degradedReasonFor(
      state.consecutiveRestarts, state.lastExit, cfg);
  };
  const persist = () => {
    state.updatedAt = new Date().toISOString();
    let tmp = null;
    try {
      tmp = writeTmpExclusiveDurable(paths.state,
        JSON.stringify(state, null, 2) + '\n', 0o600);
      // chmod before rename; failure logs with context, state still
      // lands (supervisor must not die on hygiene).
      try { fs.chmodSync(tmp, 0o600); }
      catch (e) {
        console.error('[supervisor] 状态文件 chmod 0600 失败 (' +
          paths.state + ')：' + require('./err-label').brokerErrLabel(e));
      }
      fs.renameSync(tmp, paths.state);
    } catch (e) {
      if (tmp) { try { fs.unlinkSync(tmp); }
        catch (err) { warnUnlink(tmp, err, '[supervisor] 状态 tmp 文件'); } }
      console.error('[supervisor] 状态落盘失败（' + require('./err-label').brokerErrLabel(e) + '）');
    }
  };
  persist();
  const heartbeat = cfg.heartbeatMs > 0
    ? setInterval(persist, cfg.heartbeatMs) : null;
  if (heartbeat) heartbeat.unref();
  let stopping = false, child = null, wakeSleep = null;
  // G50: one guard across generations serializes health polls
  // and stamps each child; see createHealthPollGuard.
  const pollGuard = createHealthPollGuard();
  const onSignal = (signal) => {
    if (stopping) return;
    stopping = true;
    console.error('[supervisor] 收到 ' + signal + '，停止 daemon 后退出');
    if (wakeSleep) wakeSleep();
    if (child) { try { child.kill('SIGTERM'); } catch (e) {} }
  };
  const sigterm = () => onSignal('SIGTERM');
  const sigint = () => onSignal('SIGINT');
  process.on('SIGTERM', sigterm);
  process.on('SIGINT', sigint);
  try {
    if (await daemonRunning(socketPath)) {
      // Adopting a foreign daemon would make an intentional IPC stop
      // indistinguishable from a crash; refuse and say so instead of
      // stealing its socket with a second daemon.
      console.error('[supervisor] daemon 已在运行（非本 supervisor 启动），' +
        '不接管；先 stop 再 autostart 才能受保活保护');
      return 0;
    }
    for (;;) {
      const childStartedAt = Date.now();
      child = spawn(process.execPath, [__filename], {
        stdio: 'inherit',
        env: { ...env, MB_SUPERVISED: '1' },
      });
      const myChild = child;
      const myGen = pollGuard.nextGen();
      state.childPid = child.pid;
      state.nextRestartDelayMs = null;
      persist();
      console.error('[supervisor] daemon 已启动 pid=' + child.pid +
        ' totalRestarts=' + state.totalRestarts +
        ' consecutiveRestarts=' + state.consecutiveRestarts);
      // Sustained-health gate: poll the child's own split health;
      // only brokerConnected+subscribed held for stableMs clears the
      // consecutive counter (and degraded). Broker-down uptime and
      // mere process life never clear it.
      const gate = new keepalive.StableHealthGate(cfg.stableMs);
      let healthTimer = null;
      let watchdogKillReason = null, healthNullSince = null;
      if (cfg.healthPollMs > 0) {
        healthTimer = setInterval(() => {
          // Serialized: a poll still in flight skips this tick
          // instead of stacking overlapping status requests.
          pollGuard.run(myGen, async (isCurrent) => {
          let health = null;
          try {
            const r = await request(socketPath, { cmd: 'status' }, 800);
            if (r && r.ok) health = r.health || null;
          } catch (e) {}
          // Child died (and maybe a new one spawned) while the
          // request was in flight: this snapshot is the old
          // generation's — drop it whole.
          if (!isCurrent() || child !== myChild) return;
          state.health = health;
          // Watchdog: alive-but-stuck daemon. Two stuck shapes:
          // (a) health reports unhealthy past watchdogMs with no
          // recovery attempt advancing (keepalive.watchdogDecision);
          // (b) IPC health unreachable past watchdogMs (hung event
          // loop). A real broker outage keeps attempts advancing,
          // so (a) stays silent and the daemon rides its own ladder.
          if (!watchdogKillReason && !stopping && cfg.watchdogMs > 0) {
            let decision = keepalive.watchdogDecision(
              health, Date.now(), cfg);
            if (health) healthNullSince = null;
            else if (healthNullSince === null) {
              healthNullSince = Date.now();
            } else {
              const ipc = keepalive.ipcWatchdogDecision(
                healthNullSince, Date.now(), cfg);
              if (ipc.fire) decision = ipc;
            }
            if (decision.fire) {
              // Re-check the generation immediately before the
              // kill: never SIGTERM a child this poll did not
              // measure.
              if (!isCurrent() || child !== myChild) return;
              watchdogKillReason = decision.reason;
              state.watchdogRestarts++;
              state.lastWatchdog = { at: new Date().toISOString(),
                reason: decision.reason, childPid: myChild.pid };
              persist();
              console.error('[supervisor] watchdog 重启 daemon pid=' +
                myChild.pid + '：' + decision.reason);
              const victim = myChild;
              try { victim.kill('SIGTERM'); } catch (e) {}
              const grace = setTimeout(() => {
                // Only escalate if this generation is still the
                // live child; an exited/replaced victim is done.
                if (!pollGuard.isCurrent(myGen) || child !== victim)
                  return;
                try { victim.kill('SIGKILL'); } catch (e) {}
              }, decision.graceMs || 5000);
              grace.unref && grace.unref();
            }
          }
          if (gate.observe(health)) {
            if (state.consecutiveRestarts > 0 || state.degraded) {
              console.error('[supervisor] brokerConnected+subscribed 持续 ' +
                cfg.stableMs + 'ms，连续重启计数清零（was ' +
                state.consecutiveRestarts + '）');
            }
            state.consecutiveRestarts = 0;
            state.healthySince = health.subscribedSince || null;
            refreshDegraded();
            persist();
          }
          }).catch((e) => console.error(
            '[supervisor] 健康轮询失败（' +
            require('./err-label').brokerErrLabel(e) + '）'));
        }, cfg.healthPollMs);
        healthTimer.unref();
      }
      const exit = await new Promise((resolve) => {
        let settled = false;
        const done = (code, signal, error) => {
          if (settled) return;
          settled = true;
          resolve({ code, signal, error: error || null });
        };
        child.on('error', (e) => done(null, null, require('./err-label').brokerErrLabel(e)));
        child.on('exit', (code, signal) => done(code, signal));
      });
      if (healthTimer) clearInterval(healthTimer);
      // Invalidate this generation before reading any per-child
      // outcome: an in-flight poll settling now is stale.
      pollGuard.invalidate();
      const uptimeMs = Date.now() - childStartedAt;
      child = null;
      state.childPid = null;
      state.lastExit = { at: new Date().toISOString(), code: exit.code,
        signal: exit.signal, uptimeMs, error: exit.error };
      // No uptime-based reset: only the sustained-health gate above
      // clears consecutiveRestarts.
      const intentional = !exit.signal && exit.code === 0;
      if (stopping || intentional) {
        state.intentionalStop = true;
        state.stopReason = stopping ? 'supervisor-signal' : 'ipc-stop';
        persist();
        console.error('[supervisor] daemon 退出 code=' + exit.code +
          ' signal=' + exit.signal + ' uptimeMs=' + uptimeMs +
          (stopping ? '（supervisor 收到停止信号）' : '（IPC stop， intentional）') +
          '，不重启');
        return 0;
      }
      if (watchdogKillReason) {
        // Supervisor-initiated recovery, not a crash: count it in
        // total/watchdog history but never toward crash-loop
        // degraded, and restart promptly.
        state.totalRestarts++;
        const delayMs = restartDelayMs(1, cfg);
        state.nextRestartDelayMs = delayMs;
        persist();
        console.error('[supervisor] watchdog 已回收 daemon（' +
          watchdogKillReason + '）；' + delayMs +
          'ms 后重启（不计 crash-loop，watchdogRestarts=' +
          state.watchdogRestarts + '）');
        if (delayMs > 0) {
          await new Promise((resolve) => {
            const timer = setTimeout(resolve, delayMs);
            wakeSleep = () => { clearTimeout(timer); resolve(); };
          });
          wakeSleep = null;
        }
        if (stopping) { persist(); return 0; }
        continue;
      }
      state.consecutiveRestarts++;
      state.totalRestarts++;
      refreshDegraded();
      const delayMs = restartDelayMs(state.consecutiveRestarts, cfg);
      state.nextRestartDelayMs = delayMs;
      persist();
      console.error('[supervisor] daemon 退出 code=' + exit.code +
        ' signal=' + exit.signal + ' uptimeMs=' + uptimeMs +
        (exit.error ? ' error=' + exit.error : '') +
        '；' + delayMs + 'ms 后第 ' + state.consecutiveRestarts +
        ' 次连续重启（totalRestarts=' + state.totalRestarts + '）' +
        (state.degraded
          ? '；DEGRADED 慢重试（永不放弃）：' + state.degradedReason : ''));
      if (delayMs > 0) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, delayMs);
          wakeSleep = () => { clearTimeout(timer); resolve(); };
        });
        wakeSleep = null;
      }
      if (stopping) { persist(); return 0; }
    }
  } finally {
    if (heartbeat) clearInterval(heartbeat);
    process.removeListener('SIGTERM', sigterm);
    process.removeListener('SIGINT', sigint);
    releaseSupervisorLock(paths.lock);
  }
}

// Supervisor summary for presence heartbeat + status IPC (owner shell
// display). Freshness is judged ONLY by the file's updatedAt, which
// the supervisor rewrites every heartbeatMs (default 15s, stale at
// 45s = 3 cycles) including during backoff waits and stable runs.
// Nothing on the read side may stamp a fresh time: if the supervisor
// dies or its writes fail, updatedAt stops and stale must show.
// Pids are deliberately not exposed.
// Code version marker: sha256 prefix of this file as loaded, so
// status shows which code a long-lived supervisor/daemon actually
// runs (a repo sync alone does not update a running supervisor).
// Frozen at load: hashing the files again per status call would
// read an already-synced repo and hide module-level drift.
let _modulesVersion = null;
try { _modulesVersion = require('./code-version').modulesVersion(); }
catch (e) { _modulesVersion = 'unknown'; }
function modulesVersion() { return _modulesVersion; }
let _codeVersion = null;
function codeVersion() {
  if (_codeVersion === null) {
    try {
      _codeVersion = crypto.createHash('sha256')
        .update(fs.readFileSync(__filename)).digest('hex').slice(0, 12);
    } catch (e) { _codeVersion = 'unknown'; }
  }
  return _codeVersion;
}
function readSupervisorStatus(socketPath, env = process.env) {
  const base = { supervised: false, consecutiveRestarts: null,
    totalRestarts: null, gaveUp: false, degraded: false,
    degradedReason: null, intentionalStop: false,
    stopReason: null, heartbeatMs: null, lastExit: null,
    watchdogRestarts: null, lastWatchdog: null,
    supervisorStartedAt: null, supervisorCodeVersion: null,
    updatedAt: null };
  // G28: malformed direct call returns the default shape instead
  // of throwing into the presence heartbeat.
  if (!isNonEmptyStr(socketPath) || !isEnvObj(env)) return base;
  if (env.MB_SUPERVISOR_STATE !== undefined &&
      !isNonEmptyStr(env.MB_SUPERVISOR_STATE)) return base;
  if (!envBool(env, 'MB_SUPERVISED', false)) return base;
  const st = readSupervisorStateFile(
    supervisorPaths(socketPath, env).state, 'supervisor status');
  if (!st) return { ...base, supervised: true };
  const e = st.lastExit;
  return { supervised: true,
    consecutiveRestarts: Number.isInteger(st.consecutiveRestarts)
      ? st.consecutiveRestarts : null,
    totalRestarts: Number.isInteger(st.totalRestarts)
      ? st.totalRestarts : null,
    gaveUp: !!st.gaveUp, // legacy; guardian never gives up
    degraded: !!st.degraded,
    degradedReason: typeof st.degradedReason === 'string'
      ? st.degradedReason : null,
    intentionalStop: !!st.intentionalStop,
    stopReason: typeof st.stopReason === 'string' ? st.stopReason : null,
    // Negative/non-integer state-file values become null (unknown):
    // passing a negative through would make signPresence throw and
    // stop the whole presence heartbeat. Positive values are
    // clamped again in normalizeSupervisor.
    heartbeatMs: st.config && Number.isInteger(st.config.heartbeatMs) &&
        st.config.heartbeatMs > 0
      ? Math.min(60000, Math.max(1000, st.config.heartbeatMs)) : null,
    lastExit: e && typeof e === 'object' ? { at: e.at || null,
      code: Number.isInteger(e.code) ? e.code : null,
      signal: typeof e.signal === 'string' ? e.signal : null } : null,
    watchdogRestarts: Number.isInteger(st.watchdogRestarts)
      ? st.watchdogRestarts : null,
    // Reason/at only — never the child pid (same no-pids rule).
    lastWatchdog: st.lastWatchdog && typeof st.lastWatchdog === 'object'
      ? { at: st.lastWatchdog.at || null,
          reason: typeof st.lastWatchdog.reason === 'string'
            ? st.lastWatchdog.reason : null } : null,
    supervisorStartedAt: typeof st.startedAt === 'string'
      ? st.startedAt : null,
    supervisorCodeVersion: typeof st.codeVersion === 'string'
      ? st.codeVersion : null,
    updatedAt: st.updatedAt || null };
}

// daemon.log rotation (batch 4a): size-capped with bounded
// retention, rotated before the append fd opens (autostart path).
// systemd units append via StandardOutput= and cannot be rotated
// by rename under the open fd; deploy/muse-bridge.logrotate
// (copytruncate) covers that path.
const DAEMON_LOG_MAX_BYTES_DEFAULT = 10 * 1024 * 1024;
const DAEMON_LOG_KEEP_DEFAULT = 3;
function rotateLogFile(logPath, env = process.env) {
  if (!isNonEmptyStr(logPath))
    throw new TypeError('logPath must be a non-empty string');
  if (!isEnvObj(env)) throw new TypeError('env must be an object');
  const { envInt } = require('./env-int');
  const maxBytes = envInt(env, 'MB_DAEMON_LOG_MAX_BYTES',
    DAEMON_LOG_MAX_BYTES_DEFAULT, { min: 1024, max: 1024 * 1024 * 1024 });
  const keep = envInt(env, 'MB_DAEMON_LOG_KEEP',
    DAEMON_LOG_KEEP_DEFAULT, { min: 0, max: 10 });
  let size;
  try { size = fs.statSync(logPath).size; }
  catch (e) { if (e && e.code === 'ENOENT') return false; throw e; }
  if (size <= maxBytes) return false;
  if (keep === 0) { fs.truncateSync(logPath, 0); return true; }
  for (let i = keep - 1; i >= 1; i--) {
    try { fs.renameSync(logPath + '.' + i, logPath + '.' + (i + 1)); }
    catch (e) { if (!e || e.code !== 'ENOENT') throw e; }
  }
  fs.renameSync(logPath, logPath + '.1');
  return true;
}

async function autostart(socketPath, env = process.env) {
  // Action-surface guard (batch G30): malformed socketPath/env
  // throw fixed wording before any spawn — path.dirname(42) and
  // spawn(env:null) previously leaked raw Node wording / silently
  // inherited the parent env.
  if (!isNonEmptyStr(socketPath))
    throw new TypeError('socketPath must be a non-empty string');
  if (!isEnvObj(env)) throw new TypeError('env must be an object');
  if (await daemonRunning(socketPath)) return true;
  const logPath = path.join(path.dirname(socketPath), 'daemon.log');
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  try { rotateLogFile(logPath, env); }
  catch (e) {
    console.error('警告：daemon.log 轮转失败 (' + logPath + ')：' +
      require('./err-label').brokerErrLabel(e));
  }
  const log = fs.openSync(logPath, 'a', 0o600);
  const args = envBool(env, 'MB_SUPERVISOR', true)
    ? [__filename, 'supervise'] : [__filename];
  const child = spawn(process.execPath, args, {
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
  const { loadKeysMulti, peersFromEnv, keysForPeer, decryptText, encryptText, parsePayload, peerBindingUpdate } = require('./crypto');
  const { validateEnvelope, maxAgeFromEnv, innerMaxAgeFromEnv,
    requireBindingFromEnv } = require('./envelope');
  const { keysDirFromEnv, inboxFromEnv, assertInboxQuota, makeInboxUsageCache, inboxLimits } = require('./paths');
  const { Dedup, sendWithRetry } = require('./reliability');
  const { AckTracker, flushQueue, enqueueMessages, openQueue,
    makePublish, nextFlushDelayMs, makeSameErrorLogger,
    queuePollMsFromEnv } = require('./outbox');
  const { readReceiptsEnabled, pairwiseReadText, ReadTracker, readLogLine } = require('./read');
  const groupwire = require('./groupwire');
  const { DuplicateGate, FailureLogThrottle } = require('./reack');
  const presenceLib = require('./presence');
  const { envInt: strictEnvInt } = require('./env-int');
  const envInt = (name, d, min = 0) => strictEnvInt(process.env, name, d, { min });
  const topic = process.env.MB_TOPIC;
  const self = process.env.MB_SELF || 'mua';
  const peer = process.env.MB_PEER || 'miumiu';
  // Multi-peer pairwise: MB_PEERS allowlist for inbound (verify by
  // sender, ACK/read back to sender); MB_PEER is the default target.
  let peers;
  try { peers = peersFromEnv(process.env); }
  catch (e) { console.error('错误：' + e.message); process.exit(1); }
  if (!peers.includes(peer)) peers.unshift(peer);
  const _te = require('./topic').topicError(topic); if (_te) { console.error('错误：' + _te); process.exit(1); }
  const keysDir = keysDirFromEnv();
  // Multi-room (spec v1): one ctx per configured room; `group`
  // stays the primary (first) room for legacy presence/status/
  // default-send surfaces, routing uses the full map.
  let openedRooms = { source: 'none', rooms: [], groups: new Map(),
    primary: null };
  try { openedRooms = groupwire.openGroups(process.env,
    { keysDir, self }); }
  catch (e) { console.error('错误：群模式配置/密钥加载失败：' + e.message); process.exit(1); }
  const group = openedRooms.primary;
  // Dual identity (MB_ROOM_IDENTITIES): `self` (MB_SELF) stays the
  // primary/pairwise-outbound identity; each room may sign/verify
  // as its own identity, and pairwise inbound accepts every one.
  const identities = openedRooms.selfIdentities || [self];
  const isSelfIdentity = (name) => identities.includes(name);
  const ensureDistribution = (room, item) =>
    groupwire.ensureDistribution(groupwire.groupForRoom(openedRooms, room), item, queue);
  // Current epoch per room for flushQueue stale-epoch judgment
  // (below retained window -> dead-letter, see outbox.js).
  const roomEpoch = (room) => {
    const ctx = groupwire.groupForRoom(openedRooms, room);
    if (!ctx) return null;
    groupwire.refresh(ctx);
    return ctx.ring.currentEpoch;
  };
  const inbox = inboxFromEnv();
  const sentLog = require('./sent-log').makeSentLogger(
    process.env, keysDir);
  const ackTimeoutMs = envInt('MB_ACK_TIMEOUT_MS', 6000, 1);
  const flushBudgetMs = envInt('MB_QUEUE_FLUSH_MS', 30000);
  const pollMs = queuePollMsFromEnv(process.env);
  let keys;
  try { keys = loadKeysMulti(keysDir, self, peers); }
  catch (e) { console.error('错误：无法加载密钥：' + e.message); process.exit(1); }
  const keysByIdentity = new Map([[self, keys]]);
  for (const id of identities) {
    if (id === self) continue;
    try { keysByIdentity.set(id, loadKeysMulti(keysDir, id, peers)); }
    catch (e) { console.error('错误：无法加载身份 ' + id +
      ' 的密钥：' + require('./err-label').brokerErrLabel(e));
      process.exit(1); }
  }
  // Owner public key (optional until ownerVisible is switched on;
  // encryptPrivateMessage fails loud then if it is missing).
  const visibility = require('./visibility');
  if (!keys.peers.owner) {
    try { keys.peers.owner = require('./crypto').loadOwnerPublic(keysDir) || undefined; }
    catch (e) { console.error('错误：owner 公钥文件无效，未载入：' + e.message); }
  }
  const visibilityFile = visibility.visibilityFileFromEnv();
  const audit = require('./audit').createAuditLog({});
  let queue = null;
  try { queue = openQueue(process.env, keysDir); }
  catch (e) { console.error('警告：离线队列不可用（' + require('./err-label').brokerErrLabel(e) + '）'); }
  const readEnabled = readReceiptsEnabled(process.env);
  const dedup = new Dedup(50000, !envBool(process.env, 'MB_DEDUP', true) ? {} :
    { file: process.env.MB_DEDUP_FILE ||
      path.join(path.dirname(keysDir), 'dedup.json') });
  // Batch E2: duplicate re-ACK/read rate limit + group digest
  // gate + inbound failure-log throttle (client/reack.js).
  const dupGate = new DuplicateGate();
  // S5: per-sender + global inbound token buckets, checked
  // after length/shape prechecks, before verify/decrypt/fsync.
  const inboundLimit = require('./inbound-limit');
  const inboundLimiter = new inboundLimit.InboundLimiter(
    inboundLimit.configFromEnv(process.env));
  const failLog = new FailureLogThrottle();
  const fail = (site, what, e) => {
    const label = require('./err-label').brokerErrLabel(e);
    failLog.report(site + '|' + what + '|' + label,
      what + '（' + label + '）');
  };
  const socketPath = socketPathFromEnv();
  // Daemon-layer single instance (keep-alive fix 2026-12-23): the
  // supervisor lock alone did not stop a manual relaunch racing
  // host autostart into two daemon sets, and the loser's shutdown
  // unlinked the winner's socket. Acquire before any broker work;
  // a live holder means refuse with exit 0 (a supervisor treats
  // child exit 0 as intentional and does not restart-loop us).
  const daemonLockPath = socketPath + '.lock';
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  if (!acquireDaemonLock(daemonLockPath)) {
    console.error('[daemon] 已有 daemon 在运行（单实例锁 ' +
      daemonLockPath + '），本进程退出、不抢 socket');
    process.exit(0);
  }
  // Socket ownership: record dev+ino after listen; shutdown only
  // unlinks a socket file that is still the one we created.
  let socketIdentity = null;
  const startedAt = new Date().toISOString();
  let connected = false;
  // Mutable client reference (proxy recovery): every closure below
  // reads the CURRENT client, so a proxy-refresh rebuild swaps the
  // connection under publish/presence/message handling atomically.
  let client = null;
  let lastPeerBinding = null, received = 0, sent = 0;
  const sendGate = createSendGate(envInt('MB_DAEMON_SEND_MAX_PENDING', 100, 1));
  // One serialized chain for send, visibility and background flush.
  const sendChain = createSendChain(sendGate);

  const presenceCfg = presenceLib.configFromEnv(process.env);
  // Split health (定版): brokerConnected vs subscribed (SUBACK),
  // lastAckAt/lastPresenceAt, disconnectedSince/reconnectAttempts/
  // degradedReason, wall+monotonic. `connected` (legacy status/send
  // gate) is exactly brokerConnected && subscribed.
  // Seed cumulative disconnect counters from the supervisor state
  // file (written every heartbeat with the health snapshot), so
  // observability counts survive daemon restarts. Bad/missing
  // values seed 0; never trust non-integer or negative counts.
  let healthSeed = {};
  const seedState = readSupervisorStateFile(
    supervisorPaths(socketPath).state, 'health 种子');
  if (seedState && seedState.health) healthSeed = {
    disconnectCount: seedState.health.disconnectCount,
    totalOutageMs: seedState.health.totalOutageMs };
  const health = new keepalive.HealthTracker(
    { endpoint: presenceCfg.endpoint, ...healthSeed });
  const syncConnected = () => { connected = health.healthy; };
  // Presence roster is dynamic: peers ∪ approved − self (owner
  // included; ReadTracker separately excludes owner — the two
  //口径 stay distinct). Recomputed on every sync so runtime
  // join/leave converges without a daemon restart.
  let groupReadTracker = null;
  const currentPresenceMembers = () => [...new Set([...peers,
    ...[...openedRooms.groups.values()].flatMap(g =>
      groupwire.approvedMembers(g) || [])])]
    .filter(m => !isSelfIdentity(m));
  let rosterMembers = currentPresenceMembers();
  const presenceTracker = new presenceLib.PresenceTracker(presenceCfg);
  const presencePub = new presenceLib.PresencePublisher({
    self, room: group ? group.room : null,
    epoch: group ? group.ring.currentEpoch : 0, selfEd: keys.selfEd,
    queuePending: () => queue ? queue.size : null,
    supervisor: () => readSupervisorStatus(socketPath, process.env),
    peerBinding: () => lastPeerBinding,
    endpoint: presenceCfg.endpoint,
    guardianSource: presenceCfg.guardianSource,
    health: () => health.snapshot(),
    heartbeatMs: presenceCfg.heartbeatMs });
  const presenceTopicFor = (member, epoch, ctx = group) =>
    presenceLib.presenceTopic(topic, ctx ? ctx.room : null, epoch,
      member);
  // One presence publisher per room identity (dual sign/verify):
  // muc-3 presence signs as lua, muc-chat-1 as mua. The primary
  // publisher stays `presencePub` for LWT/agent-state surfaces;
  // MQTT carries a single will, so only the primary identity
  // gets an LWT — secondary identities go stale by heartbeat age.
  const presencePubs = [];
  if (openedRooms.groups.size) {
    for (const ctx of openedRooms.groups.values()) {
      presencePubs.push({ ctx, identity: ctx.self,
        pub: ctx === group ? presencePub :
          new presenceLib.PresencePublisher({
            self: ctx.self, room: ctx.room,
            epoch: ctx.ring.currentEpoch, selfEd: ctx.selfEd,
            queuePending: () => queue ? queue.size : null,
            supervisor: () =>
              readSupervisorStatus(socketPath, process.env),
            peerBinding: () => lastPeerBinding,
            endpoint: presenceCfg.endpoint,
            guardianSource: presenceCfg.guardianSource,
            health: () => health.snapshot(),
            heartbeatMs: presenceCfg.heartbeatMs }) });
    }
  } else {
    presencePubs.push({ ctx: null, identity: self, pub: presencePub });
  }
  let presenceTopics = new Map(); // topic -> member
  function refreshPresenceTopics() {
    for (const { ctx, pub } of presencePubs) {
      if (ctx) { groupwire.refresh(ctx); pub.epoch = ctx.ring.currentEpoch; }
    }
    const epoch = group ? group.ring.currentEpoch : 0;
    // LWT topic must follow epoch too (takes effect next CONNECT;
    // the live connection's will cannot be changed). The will
    // belongs to the primary room identity.
    if (client && client.options && client.options.will)
      client.options.will.topic =
        presenceTopicFor(group ? group.self : self, epoch);
    const members = currentPresenceMembers();
    // Leave: drop only the presence tracker record (a rejoin's
    // fresh heartbeat must not be rejected against the stale
    // record); ReadTracker.byId old reads are preserved, only
    // its required set follows the new roster.
    for (const m of rosterMembers)
      if (!members.includes(m)) presenceTracker.forget(m);
    rosterMembers = members;
    if (groupReadTracker && group)
      groupReadTracker.setMembers(groupwire.approvedMembers(group) || []);
    const next = new Map();
    // Per room: subscribe that room's members on that room's
    // presence topics (identity sets differ per room). Peers who
    // are in no room keep the legacy primary-room topic.
    const roomCtxs = openedRooms.groups.size
      ? [...openedRooms.groups.values()] : [null];
    const covered = new Set();
    for (const ctx of roomCtxs) {
      const roomEpoch = ctx ? ctx.ring.currentEpoch : 0;
      const roomMembers = ctx
        ? (groupwire.approvedMembers(ctx) || [])
            .filter(m => !isSelfIdentity(m))
        : members;
      for (const m of roomMembers) {
        covered.add(m);
        next.set(presenceTopicFor(m, roomEpoch, ctx),
          { member: m, ctx });
        // Transition: keep previous-epoch topic subscribed until
        // a current-epoch record cuts it over (tracker).
        if (ctx && roomEpoch > 1)
          next.set(presenceTopicFor(m, roomEpoch - 1, ctx),
            { member: m, ctx });
      }
    }
    for (const m of members) {
      if (covered.has(m)) continue;
      next.set(presenceTopicFor(m, epoch), { member: m, ctx: group });
      if (group && epoch > 1)
        next.set(presenceTopicFor(m, epoch - 1),
          { member: m, ctx: group });
    }
    presenceTopics = next;
    return [...next.keys()];
  }
  // Topic-level subscription diff: subscribed + pending so a sync
  // during an in-flight SUBACK never double-subscribes, and
  // removed topics are unsubscribed. Disconnect clears the ledger
  // (broker-side subs die with the connection) so reconnect
  // re-subscribes the full desired set — the roster-change-during-
  // outage fallback. Stale-callback guards live in the ledger:
  // subscribe callbacks carry their attempt token (mismatch =
  // ignored whole), unsubscribe failures carry their generation
  // (older generation = dropped, no phantom restore).
  const presenceLedger = createPresenceLedger();
  function syncPresenceSubscriptions() {
    // Roster/ReadTracker refresh runs even with presence disabled;
    // only the wire subscribe/unsubscribe ops are gated.
    const desired = new Set(refreshPresenceTopics());
    if (!presenceCfg.enabled || !health.brokerConnected || !client)
      return;
    const c = client;
    // F1 SUBACK timeout: expire stale pending first so this same
    // sync retries them; log throttled, count only (no topics).
    const expired = presenceLedger.expirePending(Date.now(), desired);
    if (expired.length)
      failLog.report('presence|suback-timeout',
        '警告：presence SUBACK 超时 ' + expired.length +
        ' 个 topic（pending 已失效，本轮重试订阅）');
    const syncGen = presenceLedger.gen;
    for (const t of presenceLedger.toSubscribe(desired)) {
      // A synchronous close mid-loop bumps the generation; stop
      // issuing wire ops against the dead connection.
      if (presenceLedger.gen !== syncGen) return;
      const token = presenceLedger.beginSubscribe(t);
      // Wake a sync at the SUBACK deadline so expiry+retry does
      // not wait for the (up to 45s) roster sync timer. If the
      // SUBACK landed meanwhile, expirePending is a no-op.
      const wake = setTimeout(syncPresenceSubscriptions,
        SUBACK_TIMEOUT_MS);
      wake.unref && wake.unref();
      try {
        c.subscribe(t, { qos: 1 }, (err, granted) => {
          // granted qos 128 is a broker refusal with err null;
          // a topic removed while pending must not land subscribed.
          const refused = subackRefused(granted);
          // ok is the wire result only: the token arbitrates
          // staleness, and the ledger mirrors broker state — a
          // topic since removed from desired is unsubscribed by
          // the next sync's removals, not dropped from tracking.
          presenceLedger.subscribeDone(t, !err && !refused, token);
        });
      } catch (e) { presenceLedger.subscribeDone(t, false, token); }
    }
    for (const r of presenceLedger.removals(desired)) {
      if (presenceLedger.gen !== syncGen) return;
      try {
        c.unsubscribe(r.topic, (err) => {
          // Broker still holds it: restore the ledger entry so
          // the next sync retries the unsubscribe (pending topics
          // included — see createPresenceLedger).
          if (err) presenceLedger.unsubscribeFailed(
            r, presenceTopics.has(r.topic));
        });
      } catch (e) {
        presenceLedger.unsubscribeFailed(r, presenceTopics.has(r.topic));
      }
    }
  }
  // Broker reconnect is daemon-owned (reconnectPeriod 0): independent
  // 1/2/5/10/20/30s ±20% jitter ladder, never counted as crash-loop.
  const brokerCfg = keepalive.brokerConfigFromEnv(process.env);
  // Cold start: proxy.env first (authoritative when it carries a
  // proxy key, empty = clear), env static proxy only as fallback
  // for a missing/keyless file. Source + hash are recorded for
  // doctor and logged; the value never is. An unreadable file
  // (non-ENOENT) falls back to env and is named by code only, so
  // a broken proxy.env cannot stop the daemon booting.
  const proxyRefresh = require('./proxy-refresh');
  const proxyEnvFile = proxyRefresh.proxyEnvPath(process.env);
  const coldProxy = proxyRefresh.resolveColdStartProxy(process.env,
    { filePath: proxyEnvFile });
  let currentProxyState = coldProxy.state;
  let proxyMeta = { hash: coldProxy.hash,
    mtimeMs: coldProxy.mtimeMs, source: coldProxy.source };
  if (coldProxy.source === 'proxy.env')
    proxyRefresh.applyProxyStateToEnv(process.env, currentProxyState);
  console.error(new Date().toISOString() + ' [daemon] ' +
    proxyRefresh.proxySourceLogLine(coldProxy) +
    (coldProxy.readErrorCode
      ? '（proxy.env 读取失败 ' + coldProxy.readErrorCode +
        '，已回退 env）' : ''));
  const proxyGate = new proxyRefresh.ProxyRefreshGate();
  const brokerUrl = require('./broker').resolveBrokerOrExit(process.env);
  // One construction path for cold start and proxy-refresh rebuild:
  // same connect options, fresh LWT (topic follows current epoch,
  // payload carries the current connId), agent from the given
  // proxy state. Options are built (and can throw on an unusable
  // proxy value) separately from connecting, so a rebuild can
  // validate the candidate, then unbind+end the old client, and
  // only then connect the new one — no overlap, and a bad
  // candidate keeps the old client untouched.
  function buildClientOpts(proxyState) {
    const opts = { connectTimeout: 8000, reconnectPeriod: 0,
      keepalive: 30 };
    if (presenceCfg.enabled) opts.will = {
      topic: presenceTopicFor(group ? group.self : self,
        presencePub.epoch),
      payload: presencePub.willPayload(), qos: 1, retain: true };
    if (proxyState.proxy) {
      const { HttpsProxyAgent } = require('https-proxy-agent');
      opts.wsOptions = { agent: new HttpsProxyAgent(proxyState.proxy) };
    }
    return opts;
  }
  client = mqtt.connect(brokerUrl, buildClientOpts(currentProxyState));
  // IPC health/status carry the proxy source+hash+mtime (never the
  // value) for doctor's source/stale-proxy checks; presence keeps
  // the raw health snapshot, so neither goes on the wire.
  // One age basis for every status surface: stat proxy.env fresh.
  // proxyMeta.mtimeMs only moves on a rebuild, so reading age from
  // it after an external refresh overstates staleness and disagrees
  // with health.proxyEnvAgeMs (observed 146s vs ~76min). The rebuild
  // stamp stays available as rebuildMtimeMs, never as age basis —
  // not even when the fresh stat fails: that yields null (age null,
  // never stale, same as a missing file) rather than reviving the
  // rebuild stamp as the age basis for one snapshot.
  const freshProxyMtimeMs = () =>
    proxyRefresh.statProxyEnvMtimeMs(proxyEnvFile);
  const healthSnapshot = () => {
    const snap = health.snapshot();
    // A refresh during an outage must clear proxy-stale at once
    // (spec docs PR #403).
    const mtimeMs = freshProxyMtimeMs();
    const stale = proxyRefresh.proxyStaleDegraded({
      brokerConnected: snap.brokerConnected,
      reconnectAttempts: snap.reconnectAttempts,
      proxyEnvMtimeMs: mtimeMs,
      nowMs: Date.now() });
    return { ...snap,
      degradedReason: stale.stale ? 'proxy-stale'
        : snap.degradedReason,
      proxyEnvAgeMs: stale.ageMs,
      proxyHash: proxyMeta.hash, proxyMtimeMs: mtimeMs,
      proxySource: proxyMeta.source };
  };
  const proxyStatus = () => {
    const mtimeMs = freshProxyMtimeMs();
    return { hash: proxyMeta.hash,
      mtimeMs, source: proxyMeta.source,
      ageMs: Number.isFinite(mtimeMs)
        ? Math.max(0, Date.now() - mtimeMs) : null,
      rebuildMtimeMs: Number.isFinite(proxyMeta.mtimeMs)
        ? proxyMeta.mtimeMs : null,
      present: !!currentProxyState.proxy,
      lastRebuildAt: proxyGate.lastRebuildAtMs === null ? null
        : new Date(proxyGate.lastRebuildAtMs).toISOString() };
  };
  // Composite room|id keys: the same mid in two rooms is two
  // messages (桃桃测试面), never one dedup/read slot.
  const groupReadIds = new Set();
  const groupReadTrackers = new Map();
  const tracker = new AckTracker({ keys, self, peer, peers,
    onAck: () => health.onAck(),
    extraControl: openedRooms.rooms.length ? (d => {
      const peek = groupwire.peekGroupPayload(d && d.text);
      const ctx = groupwire.groupForRoom(openedRooms, peek && peek.room);
      if (!ctx) return null;
      const ctl = groupwire.groupControl(ctx, d);
      if (ctl) ctl.room = ctx.room;
      if (ctl && ctl.kind === 'read') {
        const key = ctx.room + '|' + ctl.id;
        if (!groupReadIds.has(key)) {
          while (groupReadIds.size >= 1024)
            groupReadIds.delete(groupReadIds.values().next().value);
          groupReadIds.add(key);
        }
      }
      if (ctl && ctl.kind === 'ack') ctl.room = ctx.room;
      return ctl;
    }) : null,
    onRead: (readId, from, ctl) => {
      const room = ctl && ctl.room;
      const ctx = room ? groupwire.groupForRoom(openedRooms, room) : null;
      if (ctx && groupReadIds.delete(room + '|' + readId)) {
        let rt = groupReadTrackers.get(room);
        if (!rt) { rt = new ReadTracker(
          groupwire.approvedMembers(ctx) || [], { self: ctx.self });
          groupReadTrackers.set(room, rt); }
        else rt.setMembers(groupwire.approvedMembers(ctx) || []);
        const st = rt.record(from, readId);
        const line = readLogLine(from, readId, {
          approved: groupwire.approvedMembers(ctx) || [],
          count: [st.readCount, st.total] });
        if (line) console.error(line);
      } else {
        const line = readLogLine(from, readId, {
          approved: group ? (groupwire.approvedMembers(group) || []) : peers });
        if (line) console.error(line);
      }
    } });
  // makePublish captures its client, so wrap it: every publish
  // resolves the current client at call time (proxy rebuilds swap
  // `client` underneath queued/flushing sends).
  const publish = (obj) => makePublish(client, topic, ackTimeoutMs)(obj);
  const waitAck = (id, ms, opts) => tracker.waitAck(id, ms, opts);
  const ackInfoFor = (id) => tracker.ackInfoFor(id);
  const onSent = (info) => sentLog({ ...info, status: 'acked' });
  function publishPresence() {
    if (!presenceCfg.enabled || !health.brokerConnected || !client)
      return;
    for (const { ctx, identity, pub } of presencePubs) {
      try { client.publish(
        presenceTopicFor(identity, pub.epoch, ctx),
        pub.payload(), { qos: 1, retain: true },
        (e) => { if (!e) health.onPresencePublished(); }); }
      catch (e) { console.error(' [daemon] presence publish failed (' +
        require('./err-label').brokerErrLabel(e) + ')'); }
    }
  }
  if (presenceCfg.enabled) {
    const t = setInterval(publishPresence, presenceCfg.heartbeatMs);
    t.unref && t.unref();
  }
  // Roster sync fallback: converges within 45s even if the
  // presence heartbeat is configured slower (min(heartbeat,
  // 45000)); runs with presence disabled too so the ReadTracker
  // roster stays fresh. Wire ops gate on brokerConnected inside;
  // changes during an outage land via reconnect full re-subscribe.
  const syncTimer = setInterval(syncPresenceSubscriptions,
    Math.min(presenceCfg.heartbeatMs, 45000));
  syncTimer.unref && syncTimer.unref();

  function runFlush() {
    if (!queue || !connected) return Promise.resolve();
    return sendChain.enqueueFlush(async () => {
      if (!connected || shuttingDown) return;
      try {
        const r = await flushQueue(queue, { publish, waitAck,
          timeoutMs: ackTimeoutMs, budgetMs: flushBudgetMs,
          shouldStop: () => !connected || shuttingDown,
          onSent, ackInfoFor, roomEpoch, ensureDistribution });
        if (r.sent.length)
          console.error('[离线队列] 已重发并收到 ACK ' + r.sent.length +
            ' 条，剩余 ' + r.remaining + ' 条');
      } catch (e) { console.error('警告：离线队列重发失败（' + require('./err-label').brokerErrLabel(e) + '）'); }
    });
  }
  if (queue && pollMs > 0) {
    // Same poll error only logs once until it changes or a poll
    // succeeds (reset), so a persistent failure cannot spam the log.
    const logPollError = makeSameErrorLogger(
      '警告：轮询离线队列失败 (queue poll)：');
    const t = setInterval(() => {
      if (!connected || sendChain.flushing || sendGate.snapshot().pending) return;
      try {
        if (nextFlushDelayMs(queue) === 0) runFlush();
        logPollError.reset();
      } catch (e) { logPollError(e); }
    }, pollMs);
    t.unref && t.unref();
  }
  let reconnectTimer = null, shuttingDown = false;
  let subscribeAttempts = 0, unbindClient = null;
  const mainSubackGuard = createMainSubackGuard();
  let lastProxyRefreshLogKey = null;
  let lastFailedProxyHash = null;
  const proxyRefreshLog = (key, line) => {
    if (key === lastProxyRefreshLogKey) return;
    lastProxyRefreshLogKey = key;
    console.error(new Date().toISOString() + ' [daemon] ' + line);
  };
  // Swap the live client for one built on the candidate proxy.
  // Candidate options are validated first (a bad proxy value
  // throws with the old client untouched); then the old client's
  // handlers are removed BEFORE end(true), and only then is the
  // new client connected and bound, so the old one can never
  // deliver a second message/ACK alongside the new one. All
  // synchronous: no event can interleave between unbind, end,
  // connect, and rebind.
  // Subscribe/presence/LWT/queue-flush then follow the exact cold-
  // start path (connect -> subscribeMain -> SUBACK -> presence
  // sync + publishPresence + runFlush).
  function rebuildClient(candidate) {
    refreshPresenceTopics(); // epoch/roster current for LWT topic
    if (presenceCfg.enabled)
      for (const { pub } of presencePubs) pub.newConnection();
    let opts;
    try { opts = buildClientOpts(candidate.state); }
    catch (e) {
      console.error('警告：代理已变化但新 client 构建失败（' +
        require('./err-label').brokerErrLabel(e) +
        '），未变化，继续原重连阶梯 (proxy rebuild failed)');
      return false;
    }
    const old = client;
    if (unbindClient) unbindClient();
    unbindClient = null;
    try { old.end(true); } catch (e) { /* already dead */ }
    try {
      client = mqtt.connect(brokerUrl, opts);
      unbindClient = bindClient(client);
    } catch (e) {
      // Connect/bind threw after the old client was ended: never
      // let it escape into the reconnect ladder (that would kill
      // the daemon on a bad rotation). Restore the old client,
      // rebind, and resume the ladder on it; the caller records
      // the failed candidate hash so the same file is not retried
      // until it changes again. Value never logged.
      console.error('警告：代理重建 connect 失败（' +
        require('./err-label').brokerErrLabel(e) +
        '），保留旧 client 继续原重连阶梯 (proxy rebuild failed)');
      client = old;
      try { unbindClient = bindClient(old); } catch (e2) {
        unbindClient = null; }
      try { old.reconnect(); } catch (e2) { /* ladder retries */ }
      return false;
    }
    currentProxyState = candidate.state;
    proxyMeta = { hash: candidate.hash, mtimeMs: candidate.mtimeMs,
      source: 'proxy.env' };
    // Keep the process env consistent with the effective proxy
    // (values are never logged); https_proxy folds into
    // HTTPS_PROXY so no stale lowercase copy shadows it.
    proxyRefresh.applyProxyStateToEnv(process.env, candidate.state);
    presenceLedger.clear(); // broker-side subs died with old client
    mainSubackGuard.invalidate();
    subscribeAttempts = 0;
    console.error(new Date().toISOString() +
      ' [daemon] 代理已刷新，client 已重建 (proxy refresh rebuild)');
    return true;
  }
  // Threshold gate (proxy-refresh.js): only a disconnect >= 60s or
  // >= 5 consecutive failed reconnect attempts re-reads the proxy
  // file at all. Hash unchanged / rate-limited / unreadable all
  // continue the original ladder; only a changed hash rebuilds.
  // Returns true when a rebuild happened (caller must not also
  // reconnect the old client).
  function maybeRefreshProxy() {
    if (shuttingDown || health.brokerConnected || !client)
      return false;
    const nowMs = Date.now();
    const gateInput = {
      disconnectedSinceMs: health.disconnectedSince, nowMs,
      failedAttempts: health.reconnectAttempts };
    if (!proxyGate.thresholdReached(gateInput)) return false;
    let candidate;
    try { candidate = proxyRefresh.readProxyEnvFile(proxyEnvFile); }
    catch (e) {
      proxyRefreshLog('read|' + health.disconnectedSince,
        '代理刷新读取失败（' +
        require('./err-label').brokerErrLabel(e) +
        '），未变化，继续原重连阶梯 (proxy unchanged)');
      return false;
    }
    // Same authority rule as cold start: a file with no proxy key
    // is not an instruction to clear an env-fallback proxy. Only
    // an explicit key (empty value included) rebuilds/clears.
    if (!proxyRefresh.hasProxyKey(candidate.parsed)) {
      proxyRefreshLog('keyless|' + health.disconnectedSince,
        'proxy.env 无代理键，不覆盖 env 回退代理，继续原重连阶梯 ' +
        '(proxy unchanged)');
      return false;
    }
    if (candidate.hash === lastFailedProxyHash) {
      proxyRefreshLog('failed-same|' + candidate.hash,
        '代理文件未变化且上次重建失败，不重复重建，继续原重连阶梯 ' +
        '(proxy rebuild failed, awaiting file change)');
      return false;
    }
    const action = proxyGate.tryAcquire({ ...gateInput,
      currentHash: proxyMeta.hash, candidateHash: candidate.hash });
    if (action === 'unchanged') {
      proxyRefreshLog('unchanged|' + health.disconnectedSince + '|' +
        candidate.hash,
        '代理未变化，继续原重连阶梯 (proxy unchanged)');
      return false;
    }
    if (action !== 'rebuild') {
      proxyRefreshLog(action + '|' + health.disconnectedSince + '|' +
        candidate.hash,
        '代理已变化但重建受限（' + action +
        '），继续原重连阶梯 (proxy rebuild deferred)');
      return false;
    }
    let ok = false;
    try { ok = rebuildClient(candidate); }
    catch (e) { ok = false; }
    finally { proxyGate.release(ok, Date.now()); }
    lastFailedProxyHash = ok ? null : candidate.hash;
    return ok;
  }
  function scheduleBrokerReconnect() {
    if (shuttingDown || reconnectTimer) return;
    // Past the threshold, a rotated proxy rebuilds immediately
    // instead of waiting out another ladder step on the dead one.
    if (maybeRefreshProxy()) return;
    const attempt = health.reconnectAttempts + 1;
    const delayMs = keepalive.brokerReconnectDelayMs(attempt, brokerCfg);
    console.error(new Date().toISOString() +
      ' [daemon] broker 断开，' + delayMs + 'ms 后第 ' + attempt +
      ' 次重连（独立退避，不计 crash-loop）');
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (shuttingDown || health.brokerConnected) return;
      // The proxy may have rotated while this ladder step waited.
      if (maybeRefreshProxy()) return;
      health.onReconnectAttempt();
      // Fresh LWT for this connection: rotate connId first so the
      // will and this connection's heartbeats share the new connId
      // and the previous connection's LWT stops matching trackers.
      if (presenceCfg.enabled && client.options.will) {
        for (const { pub } of presencePubs) pub.newConnection();
        client.options.will.payload = presencePub.willPayload();
      }
      try { client.reconnect(); } catch (e) { scheduleBrokerReconnect(); }
    }, delayMs);
    reconnectTimer.unref && reconnectTimer.unref();
  }
  function subscribeMain() {
    const c = client;
    if (!c) return;
    // One failure path for err / refusal / SUBACK timeout: stamp
    // the retry (health.lastSubscribeRetryAt), stay
    // not-subscribed, retry on the reconnect ladder.
    const failSubscribe = (label) => {
      subscribeAttempts++;
      health.onSubscribeRetry();
      const delayMs = keepalive.brokerReconnectDelayMs(
        subscribeAttempts, brokerCfg);
      console.error('错误：订阅失败（' + label + '）；' + delayMs +
        'ms 后重试订阅（health=not-subscribed）');
      health.lastError = label;
      const t = setTimeout(() => {
        if (!shuttingDown && health.brokerConnected) subscribeMain();
      }, delayMs);
      t.unref && t.unref();
    };
    // Arm the 15s SUBACK timer before the wire SUB (presence
    // ledger pattern): a SUBACK that never arrives expires the
    // attempt token and retries on the ladder instead of
    // stranding connected-but-unsubscribed until guardian's
    // disconnectedSince threshold. begin() null = an attempt is
    // already pending; never double-SUB.
    const token = mainSubackGuard.begin(() => {
      if (shuttingDown || c !== client || !health.brokerConnected)
        return;
      failSubscribe('suback-timeout');
    });
    if (token === null) return;
    try {
      c.subscribe(topic, { qos: 1 }, (err, granted) => {
      // Token first: a late SUBACK after timeout/disconnect/
      // rebuild mismatches and is ignored whole — it must
      // neither claim subscribed nor settle the retry attempt.
      if (!mainSubackGuard.settle(token)) return;
      // Stale SUBACK (disconnected/shutting down/client rebuilt
      // since the SUB): neither claim subscribed nor schedule a
      // retry against a dead connection — reconnect/rebuild
      // re-subscribes from scratch.
      if (shuttingDown || c !== client || !health.brokerConnected)
        return;
      // G50: granted qos 128 is a broker refusal with err null —
      // same口径 as presence: retry on the ladder, health stays
      // not-subscribed, never report subscribed.
      const refused = !err && subackRefused(granted);
      if (err || refused) {
        failSubscribe(refused ? 'subscribe-refused'
          : require('./err-label').brokerErrLabel(err));
        return;
      }
      subscribeAttempts = 0;
      health.onSubscribed(); syncConnected();
      console.error(new Date().toISOString() +
        ' [daemon] 已连接并订阅 disconnectCount=' +
        health.disconnectCount + ' totalOutageMs=' +
        health.totalOutageMs);
      if (presenceCfg.enabled) {
        syncPresenceSubscriptions();
        publishPresence();
      }
      runFlush();
      });
    } catch (e) {
      // Synchronous subscribe throw: settle the attempt (no
      // callback will ever arrive) and take the failure ladder,
      // same as presence subscribeDone(false) on throw.
      if (mainSubackGuard.settle(token) &&
          !shuttingDown && c === client && health.brokerConnected)
        failSubscribe(require('./err-label').brokerErrLabel(e));
    }
  }
  function onClientConnect(c) {
    if (c !== client || shuttingDown) return; // stale client
    health.onBrokerConnected(); syncConnected();
    subscribeMain();
  }
  function onBrokerDown(c, err) {
    if (c !== client) return; // stale client (proxy rebuild)
    // Broker-side subscriptions die with the connection: clear
    // the ledger (bumps its generation, invalidating pending
    // subscribe tokens and in-flight unsubscribe failures) so
    // reconnect re-subscribes the full desired roster set.
    presenceLedger.clear();
    mainSubackGuard.invalidate();
    const was = health.brokerConnected || health.subscribed;
    health.onDisconnected(err); syncConnected();
    if (was) console.error(new Date().toISOString() +
      ' [daemon] broker 已断开 disconnectedSince=' +
      health.snapshot().disconnectedSince);
    scheduleBrokerReconnect();
  }
  function onClientError(c, e) {
    if (c !== client) return; // stale client (proxy rebuild)
    console.error('警告：broker 连接错误（' + require('./err-label').brokerErrLabel(e) + '）');
    health.lastError = require('./err-label').brokerErrLabel(e);
    if (!health.brokerConnected) scheduleBrokerReconnect();
  }
  // All client event handlers in one place: a proxy-refresh
  // rebuild unbinds the old client (exact handler refs) before
  // end(true) and binds the new one, so no double message/ACK.
  // Handlers also stale-check `c !== client` as a second guard.
  function bindClient(c) {
    const onConnect = () => onClientConnect(c);
    const onClose = () => onBrokerDown(c);
    const onOffline = () => onBrokerDown(c);
    const onError = (e) => onClientError(c, e);
    const onMessage = (t, m) => onClientMessage(c, t, m);
    c.on('connect', onConnect);
    c.on('close', onClose);
    c.on('offline', onOffline);
    c.on('error', onError);
    c.on('message', onMessage);
    return () => {
      c.removeListener('connect', onConnect);
      c.removeListener('close', onClose);
      c.removeListener('offline', onOffline);
      c.removeListener('error', onError);
      c.removeListener('message', onMessage);
    };
  }

  // Pairwise ACK/read sign as the identity the message was
  // addressed to (dual identity: a mua-addressed DM is ACKed by
  // mua, never by lua).
  function ackPayload(d, identity = self) {
    const id = crypto.randomUUID(), ts = new Date().toISOString();
    const idKeys = keysByIdentity.get(identity) || keys;
    const inner = JSON.stringify(
      { from: identity, type: 'ack', ack_id: d.id, ts });
    return JSON.stringify({ from: identity, id, ts,
      text: encryptText(inner, keysForPeer(idKeys, d.from),
        identity, d.from, { id, ts }) });
  }
  function readPayload(d, identity = self) {
    const id = crypto.randomUUID(), ts = new Date().toISOString();
    const idKeys = keysByIdentity.get(identity) || keys;
    return JSON.stringify({ from: identity, id, ts,
      text: pairwiseReadText({ keys: keysForPeer(idKeys, d.from),
        self: identity, peer: d.from, readId: d.id, id, ts }) });
  }

  function groupAckPayload(d, ctx = group) {
    const id = crypto.randomUUID();
    const text = groupwire.groupAckText(ctx, d, id);
    if (!text) return null; // self not a member of this room: skip
    return JSON.stringify({ from: ctx.self, id,
      ts: new Date().toISOString(), text });
  }
  function groupReadPayload(d, ctx = group) {
    const id = crypto.randomUUID();
    const text = groupwire.groupReadText(ctx, d, id);
    if (!text) return null;
    return JSON.stringify({ from: ctx.self, id,
      ts: new Date().toISOString(), text });
  }
  function publishGroupControl(payload) {
    if (payload) client.publish(topic, payload, { qos: 1 });
  }
  // Cached inbox usage (60s TTL + directory-stamp external-write
  // detection, paths.makeInboxUsageCache).
  const inboxCache = makeInboxUsageCache(inbox);
  function writeInbox(from, plain, groupRoom, mid) {
    const incoming = Buffer.byteLength(plain) + 1;
    assertInboxQuota(inbox, incoming, process.env, inboxCache.usage());
    const ts = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);
    const name = groupRoom
      ? `${from}-group-${groupRoom}-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`
      : `${from}-realtime-${ts}-${crypto.randomBytes(3).toString('hex')}.txt`;
    fs.mkdirSync(inbox, { recursive: true, mode: 0o700 });
    // fsync before the ACK that follows: an ACKed message must
    // survive a crash, or the sender drops it from its queue.
    const stampBefore = inboxCache.stamp(); // G60① tight pre-write proof
    writeExclusiveDurable(path.join(inbox, name), plain + '\n', 0o600);
    inboxCache.noteWrite(incoming, stampBefore);
    received++;
    // Metadata only: mid + filename reconcile against the sender's
    // sent.jsonl; the body never goes to the log.
    console.error('[daemon] 收到消息 ' + name + ' mid=' + (mid || '-') +
      ' from=' + from);
    return name;
  }
  // Inbound room envelope: distribution applied+persisted before ACK,
  // room message to inbox then group ACK + read receipt. Duplicates
  // re-ACK (and re-read for messages) without re-delivering, rate
  // limited per (id, from) with ack/read separate keys (batch E2).
  // Group duplicate fast path needs an exact (id, from, digest)
  // hit recorded at delivery; a miss (forged text, unknown id,
  // restart) falls through to full verification and only a
  // verified duplicate is replied to -- forged gets zero publish.
  function replyGroupDuplicate(d, entry, ctx = group) {
    // Refresh first (stamp-cached) so a rotated-out leaver does
    // not keep earning replies off a stale approved list.
    groupwire.refresh(ctx);
    const approved = groupwire.approvedMembers(ctx) || [];
    // Construct before consuming the rate slot: a payload-build
    // failure must not burn the window. Ack/read independent.
    if (entry.acked) {
      let payload = null;
      try { payload = groupAckPayload(d, ctx); }
      catch (e) { fail('daemon-group', '警告：发送群 ACK 失败 (group ack, duplicate)', e); }
      if (payload && dupGate.allow('ack', ctx.room + '|' + d.id, d.from, approved))
        try { client.publish(topic, payload, { qos: 1 }); }
        catch (e) { fail('daemon-group', '警告：发送群 ACK 失败 (group ack, duplicate)', e); }
    }
    if (entry.read && readEnabled) {
      let payload = null;
      try { payload = groupReadPayload(d, ctx); }
      catch (e) { fail('daemon-group', '警告：发送群已读回执失败 (group read, duplicate)', e); }
      if (payload && dupGate.allow('read', ctx.room + '|' + d.id, d.from, approved))
        try { client.publish(topic, payload, { qos: 1 }); }
        catch (e) { fail('daemon-group', '警告：发送群已读回执失败 (group read, duplicate)', e); }
    }
  }
  // Member resync (§8.2) helpers, kept outside handleGroup.
  function publishMemberResyncRequest(ctx) {
    const req = groupwire.buildMemberResyncRequest(ctx);
    client.publish(topic, JSON.stringify({ from: ctx.self,
      id: crypto.randomUUID(), ts: new Date().toISOString(),
      text: req.text }), { qos: 1 });
    return req;
  }
  function maybeAutoMemberResync(ctx, d) {
    // A group message from a newer epoch than ours means we
    // missed a distribution: ask the room for the current key,
    // at most once a minute per room.
    try {
      const peek = groupwire.peekGroupPayload(d.text);
      const nowMs = Date.now();
      if (peek && peek.kind === 'group-msg' &&
          peek.room === ctx.room &&
          Number.isSafeInteger(peek.epoch) &&
          peek.epoch > ctx.ring.currentEpoch &&
          (ctx.ring.members || []).includes(ctx.self) &&
          nowMs - (ctx._memberResyncAutoAt || 0) >= 60000) {
        ctx._memberResyncAutoAt = nowMs;
        publishMemberResyncRequest(ctx);
        console.error('[member-resync] 房间 ' + ctx.room +
          ' 本地 epoch ' + ctx.ring.currentEpoch + ' 落后 ' +
          peek.epoch + '，已自动请求当前 epoch 群密钥');
      }
    } catch (err) {
      fail('daemon-group', '发送 member-resync 请求失败', err);
    }
  }
  function handleMemberResyncResult(r) {
    // Publish the signed response once; installed/current is
    // local state only. No ACK/inbox. True = handled.
    if (r.kind === 'member-resync-resp') {
      try {
        client.publish(topic, JSON.stringify({ from: r.from,
          id: crypto.randomUUID(), ts: new Date().toISOString(),
          text: r.text }), { qos: 1 });
        console.error('[member-resync] 房间 ' + r.room +
          ' 已响应成员请求，当前 epoch ' + r.epoch +
          '（只发当前 epoch，不轮换）');
      } catch (e) {
        fail('daemon-group', '发送 member-resync 响应失败', e);
      }
      failLog.reset('daemon-group|');
      return true;
    }
    if (r.kind === 'member-resync-resp-ignored') return true;
    if (r.kind === 'member-resync-installed' ||
        r.kind === 'member-resync-current') {
      console.error('[member-resync] 房间 ' + r.room + ' ' +
        (r.kind === 'member-resync-installed'
          ? '已安装 epoch ' + r.epoch + ' 群密钥'
          : '已是当前 epoch ' + r.epoch));
      failLog.reset('daemon-group|');
      return true;
    }
    return false;
  }
  function handleOwnerResyncResult(r) {
    // Owner resync (§8.1): publish the signed response (current
    // epoch key wrapped to owner) once; no ACK, no inbox notice.
    // A response from another member is addressed to the owner
    // and ignored whole. True = handled.
    if (r.kind === 'owner-resync-resp') {
      try {
        client.publish(topic, JSON.stringify({ from: r.from,
          id: crypto.randomUUID(), ts: new Date().toISOString(),
          text: r.text }), { qos: 1 });
        console.error('[owner-resync] 房间 ' + r.room +
          ' 已响应 owner 请求，当前 epoch ' + r.epoch +
          '（只发当前 epoch，不轮换）');
      } catch (e) {
        fail('daemon-group', '发送 owner-resync 响应失败', e);
      }
      failLog.reset('daemon-group|');
      return true;
    }
    return r.kind === 'owner-resync-resp-ignored';
  }
  // Same-epoch rotation fork: verified distribution, divergent
  // key/member table. Alert loudly (log + one inbox notice per
  // envelope id), never ACK -- a stale ACK would tell the rotator
  // the fork converged and stop its retries. Local ring untouched;
  // resolution is a coordinated rotation to a higher epoch on one
  // branch, not an automatic merge.
  function reportGroupKeyFork(ctx, d, dedupKey, wasDuplicate, e) {
    const epoch = Number.isSafeInteger(e.epoch) ? e.epoch : '?';
    console.error('[group-key-fork] 房间 ' + ctx.room + ' epoch ' +
      epoch + ' 收到 ' + d.from + ' 与本地同 epoch 但 key/成员表' +
      '不同的分发（疑似并发轮换分叉），未应用、不回 ACK，本地 ring' +
      '未改动。需协调选定一支后轮换到更高 epoch。');
    if (!wasDuplicate) {
      try {
        const noticeName = writeInbox(d.from,
          '[group-key-fork] room=' + ctx.room + ' epoch=' + epoch +
          ' from=' + d.from + '：同 epoch 分发与本地 key/成员表不同' +
          '（疑似并发轮换分叉），未应用、未回 ACK。需协调选定一支' +
          '后轮换到更高 epoch，不要把任一支当 stale 忽略。',
          ctx.room, d.id);
        dedup.check(dedupKey, { from: d.from,
          kind: 'group-key-fork', inboxName: noticeName });
      } catch (err) {
        fail('daemon-group', 'fork 通知写 inbox 失败，不回 ACK', err);
      }
    }
  }
  function handleGroup(d, ctx = group) {
    const dedupKey = ctx.room + '|' + d.id;
    // Legacy plain-id entries (pre-multi-room) still count for the
    // primary room only; other rooms use the composite key alone.
    const wasDuplicate = dedup.has(dedupKey) ||
      (ctx === group && dedup.has(d.id));
    if (wasDuplicate) {
      const entry = dupGate.lookup(dedupKey, d.from, d.text) ||
        (ctx === group ? dupGate.lookup(d.id, d.from, d.text) : null);
      if (entry && entry.kind === 'msg') { replyGroupDuplicate(d, entry, ctx); failLog.reset('daemon-group|'); return; }
      // Digest miss: verify below; never reply on plaintext id.
    }
    let r;
    try {
      r = groupwire.handleGroupEnvelope(ctx, d, {
        audit: (entry) => {
          try { audit.record(entry); }
          catch (e) { console.error('警告：resync 审计记录失败 (audit, result=' +
            entry.result + ' room=' + (entry.room || '-') + ')（' +
            require('./err-label').brokerErrLabel(e) + '）'); }
        },
      });
    }
    catch (e) {
      if (e && e.code === 'group-key-fork') {
        reportGroupKeyFork(ctx, d, dedupKey, wasDuplicate, e);
        return;
      }
      maybeAutoMemberResync(ctx, d);
      fail('daemon-group', '群消息处理失败，不回 ACK', e); return;
    }
    if (handleOwnerResyncResult(r)) return;
    if (handleMemberResyncResult(r)) return;
    // Stale distribution is signature-verified and key-compared
    // (same epoch) but not applied, so it does not count as
    // decrypted for the binding tri-state.
    if (r.kind !== 'group-key-stale') notePeerBinding(d, true, true, ctx);
    if (r.kind === 'ack' || r.kind === 'read') return; // tracker consumed
    if (r.kind === 'group-closed' || r.kind === 'group-removed') {
      // Verified owner-signed leave: ring already tombstoned and
      // persisted by groupwire. Notice to inbox (once; a verified
      // duplicate retry after a lost ACK does not re-notify when
      // dedup already recorded it), ACK under the old epoch key
      // when groupwire built one so sender retries stop.
      const notice = r.kind === 'group-closed'
        ? '[group-closed] 房间 ' + ctx.room + ' 已被 owner 关闭（epoch ' +
          r.epoch + '），本端已自动退房并清除群密钥。请从配置中删除该房间' +
          '（MB_ROOMS/MB_ROOM）后重启 daemon；未删除前该房间无法收发。'
        : '[group-removed] 你已被 owner 移出房间 ' + ctx.room +
          '（epoch ' + r.epoch + '，现成员 ' + r.members.join(',') +
          '），本端已自动退房并清除群密钥。请从配置中删除该房间' +
          '（MB_ROOMS/MB_ROOM）后重启 daemon。';
      console.error('[群模式] ' + notice);
      let noticeInboxName = null;
      if (!(r.duplicate && wasDuplicate)) {
        try {
          noticeInboxName = writeInbox(r.from, notice, ctx.room, d.id);
        } catch (e) { fail('daemon-group', '退房通知写 inbox 失败，不回 ACK', e); return; }
      }
      dedup.check(dedupKey, { from: d.from, kind: r.kind,
        inboxName: noticeInboxName });
      dupGate.record(dedupKey, d.from, d.text,
        { acked: true, kind: r.kind });
      if (r.ackText && r.ackId) {
        try {
          client.publish(topic, JSON.stringify({ from: ctx.self,
            id: r.ackId, ts: new Date().toISOString(),
            text: r.ackText }), { qos: 1 });
        } catch (e) { fail('daemon-group', '发送退房 ACK 失败', e); }
      }
      syncPresenceSubscriptions();
      publishPresence();
      failLog.reset('daemon-group|');
      return;
    }
    // Dedup is recorded only after the inbox write below succeeds:
    // recording first would turn a crash/write failure into silent
    // loss (retry seen as duplicate, ACKed, never delivered).
    if (r.kind === 'group-key' || r.kind === 'group-key-stale') {
      // group-key duplicate is checked separately from messages:
      // verified stale distribution gets a rate-limited ACK only,
      // never a read receipt, never a second inbox notice.
      if (wasDuplicate && r.kind === 'group-key-stale') {
        dupGate.record(dedupKey, d.from, d.text, { acked: true, kind: 'group-key' });
        replyGroupDuplicate(d, { acked: true, read: false }, ctx);
        failLog.reset('daemon-group|');
        return;
      }
      console.error('[群模式] 房间 ' + ctx.room + ' ' + (r.kind === 'group-key'
        ? '已应用 epoch ' + r.epoch + ' 群密钥（' + r.reason +
          '，成员 ' + r.members.join(',') + '）'
        : '已持有 epoch ' + r.epoch + ' 群密钥，重复分发'));
      let keyInboxName = null;
      if (r.kind === 'group-key') {
        try {
          keyInboxName = writeInbox(r.from,
            '[group-key] room=' + ctx.room + ' epoch=' +
            r.epoch + ' reason=' + r.reason + ' members=' +
            r.members.join(','), ctx.room, d.id);
        } catch (e) { fail('daemon-group', '群密钥通知写 inbox 失败，不回 ACK', e); return; }
      }
      dedup.check(dedupKey, { from: d.from, kind: 'group-key',
        inboxName: keyInboxName });
      dupGate.record(dedupKey, d.from, d.text,
        { acked: true, kind: 'group-key' });
      publishGroupControl(groupAckPayload(d, ctx));
      syncPresenceSubscriptions();
      publishPresence();
      failLog.reset('daemon-group|');
      return;
    }
    if (wasDuplicate) {
      // Verified duplicate (digest miss / restart): reply only,
      // never re-deliver; backfill the digest entry first.
      // Backfill ack only: a read receipt the original delivery
      // may never have sent must not be invented here.
      const entry = { acked: true, read: false };
      dupGate.record(dedupKey, d.from, d.text, entry);
      replyGroupDuplicate(d, entry, ctx);
      failLog.reset('daemon-group|');
      return;
    }
    let groupInboxName;
    try { groupInboxName = writeInbox(r.from, r.plain, ctx.room, d.id); }
    catch (e) { fail('daemon-group', '群消息写 inbox 失败，不回 ACK', e); return; }
    dedup.check(dedupKey, { from: d.from, kind: 'msg',
      inboxName: groupInboxName });
    dupGate.record(dedupKey, d.from, d.text,
      { acked: true, read: readEnabled });
    publishGroupControl(groupAckPayload(d, ctx));
    if (readEnabled)
      try { publishGroupControl(groupReadPayload(d, ctx)); }
      catch (e) { console.error('警告：发送已读回执失败（' + require('./err-label').brokerErrLabel(e) + '）'); }
    failLog.reset('daemon-group|');
  }

  // lastPeerBinding tri-state (crypto.js peerBindingUpdate): only a
  // signature-verified payload addressed to us (pairwise to=self, or
  // our group room) may move it. Called with decrypted=false on
  // arrival (verified downgrade evidence -> false; bound stays
  // pending) and decrypted=true after a successful decrypt/consume
  // (bound -> true). Bad signature / decrypt failure never moves it.
  function notePeerBinding(d, isGroup, decrypted, ctx = group) {
    try {
      const p = parsePayload(d.text);
      if (p.from !== d.from) return;
      if (!isGroup && !isSelfIdentity(p.to)) return;
      let senderEd = null;
      try {
        senderEd = isGroup
          ? groupwire.loadPublicKeys(ctx, d.from).ed25519
          : (keys.peers[d.from] && keys.peers[d.from].ed25519);
      } catch (e) { return; }
      const prev = lastPeerBinding;
      lastPeerBinding = peerBindingUpdate(prev, p, d.id,
        { senderEd, decrypted, maxAgeMs: innerMaxAgeFromEnv() });
      if (lastPeerBinding !== prev && presenceCfg.enabled)
        publishPresence(); // owner shell sees the tri-state promptly
    } catch (e) { /* unverifiable payload: state untouched */ }
  }

  function onClientMessage(c, t, m) {
    if (c !== client) return; // stale client (proxy rebuild)
    if (presenceTopics.has(t)) {
      const entry = presenceTopics.get(t);
      const member = typeof entry === 'string' ? entry : entry.member;
      const pctx = typeof entry === 'string' ? group : entry.ctx;
      // S5: length check before toString()/verify; over-limit
      // presence is dropped, never applied.
      if (m.length > inboundLimit.MAX_PRESENCE_BYTES) return;
      if (!inboundLimiter.allowPresence(member)) return;
      try {
        const pub = pctx ? groupwire.loadPublicKeys(pctx, member)
          : keys.peers[member];
        const rec = presenceLib.parsePresence(m.toString(), pub.ed25519,
          { expectFrom: member, room: pctx ? pctx.room : null });
        presenceTracker.apply(rec);
      } catch (e) { /* unverified presence never counts */ }
      return;
    }
    if (m.length > 1024 * 1024) return;
    let d; try { d = JSON.parse(m.toString()); } catch (e) { return; }
    if (d && isSelfIdentity(d.from)) return;
    const peek = openedRooms.rooms.length
      ? groupwire.peekGroupPayload(d && d.text) : null;
    const groupCtx = groupwire.groupForRoom(openedRooms,
      peek && peek.room);
    const isGroup = !!groupCtx;
    // Unknown-room group payload: drop silently, never fall through
    // to the pairwise decrypt/noise path.
    if (peek && peek.room && !groupCtx) return;
    // Group senders (e.g. owner) need not be pairwise peers; the
    // signed payload + approved-member check in groupwire decide.
    const allowed = isGroup
      ? [...new Set([...peers,
          ...(groupwire.approvedMembers(groupCtx) || []),
          // Owner resync request (§8.1): let the envelope reach
          // groupwire even if the ring table is stale; groupwire
          // still requires owner signature + owner in the table.
          ...(peek.kind === 'owner-resync-req' ? ['owner'] : [])])]
      : peers;
    // S5: rate limit before envelope validation/verify/decrypt;
    // only approved names key a per-sender bucket. Over-limit:
    // silent drop (no ACK/inbox/dedup), sender queue retries.
    if (!inboundLimiter.allow(
      d && allowed.includes(d.from) ? d.from : null)) return;
    if (validateEnvelope(d, { peers: allowed, maxAgeMs: maxAgeFromEnv() })) return;
    notePeerBinding(d, isGroup, false, groupCtx || group);
    if (tracker.handle(d)) { // ACK/read: verified+decrypted, consumed
      notePeerBinding(d, isGroup, true, groupCtx || group);
      return;
    }
    if (isGroup) return handleGroup(d, groupCtx);
    // Pairwise payload addressed to another peer on the shared topic:
    // not ours, ignore silently instead of logging a decrypt failure.
    let identity = self;
    try {
      const p = parsePayload(d.text);
      if (p && p.to) {
        if (!isSelfIdentity(p.to)) return;
        identity = p.to;
      }
      if (p && p.wraps && !identities.some(id => p.wraps[id]))
        return; // not for us
      if (p && p.wraps && p.wraps[identity] === undefined &&
          identities.some(id => p.wraps[id]))
        identity = identities.find(id => p.wraps[id]);
    } catch (e) { /* decrypt below reports it */ }
    let plain;
    try {
      plain = visibility.decryptPrivateMessage(d.text,
        { keys: keysByIdentity.get(identity) || keys,
          self: identity, from: d.from,
          meta: { id: d.id, requireBinding: requireBindingFromEnv(),
            maxAgeMs: innerMaxAgeFromEnv() } });
    } catch (e) {
      fail('daemon-pairwise', '解密/验签失败，不回 ACK', e); return;
    }
    notePeerBinding(d, false, true);
    try {
      const inner = JSON.parse(plain);
      if (inner && (inner.type === 'ack' || inner.type === 'read')) return;
      if (inner && inner.type === 'visibility-change') {
        // Signed switch event: update per-peer state + audit
        // metadata, ACK, never write to inbox as a message.
        // Duplicate first: re-ACK without re-applying state/audit.
        if (dedup.has(d.id)) {
          console.error('[daemon] 重复 visibility-change mid=' + d.id +
            ' from=' + d.from + '，re-ACK 不重复应用');
          let payload = null;
          try { payload = ackPayload(d, identity); }
          catch (e) { fail('daemon-pairwise', '警告：发送 ACK 失败 (visibility duplicate)', e); }
          if (payload && dupGate.allow('ack', d.id, d.from, peers))
            client.publish(topic, payload, { qos: 1 });
          return;
        }
        const ev = visibility.parseVisibilityChange(inner);
        // Strict load + monotonic apply: corrupt state or a failed
        // save must throw out to the handler below (no inbox, no
        // ACK, retryable) — never default-apply and ACK. A stale
        // replay is ACKed without touching state.
        const state = visibility.loadVisibilityState(visibilityFile,
          { strict: true });
        if (visibility.applyVisibilityChange(state, d.from, ev) ===
            'stale') {
          dedup.check(d.id, { from: d.from,
            kind: 'visibility-change' });
          client.publish(topic, ackPayload(d, identity), { qos: 1 });
          return;
        }
        visibility.saveVisibilityState(visibilityFile, state);
        try { audit.record({ type: 'visibility-change', actor: d.from,
          scope: ev.scope, ownerVisible: ev.ownerVisible, mid: d.id }); }
        catch (e) { console.error('警告：visibility-change 审计记录失败 (audit, actor=' +
          d.from + ' scope=' + ev.scope + ' mid=' + d.id + ')（' + require('./err-label').brokerErrLabel(e) + '）'); }
        dedup.check(d.id, { from: d.from,
          kind: 'visibility-change' });
        client.publish(topic, ackPayload(d, identity), { qos: 1 });
        return;
      }
      if (inner && inner.type === 'msg') plain = inner.body;
    } catch (e) {
      // A visibility-change that fails parse/load/save never falls
      // through to the inbox as a plain message and is never ACKed:
      // the sender retries, dedup was not recorded.
      let isVis = false;
      try { isVis = JSON.parse(plain).type === 'visibility-change'; }
      catch { /* not JSON: plain message path */ }
      if (isVis) {
        fail('daemon-pairwise', 'visibility-change 处理失败，不落 inbox 不回 ACK', e);
        return;
      }
    }
    if (dedup.has(d.id)) {
      // Pairwise duplicates reach here only after decrypt/verify
      // above, so no digest gate is needed; rate-limit the reply.
      // Ack-semantics batch: re-ACK only a recorded kind=msg
      // delivery (a group-key/visibility id collision must not earn
      // a message ACK), always log mid/from, and warn when the
      // recorded inbox file is gone. Legacy rows without metadata
      // still re-ACK (migration) with a visible note.
      const dupMeta = dedup.meta(d.id);
      if (dupMeta && dupMeta.kind && dupMeta.kind !== 'msg') {
        console.error('[daemon] 重复非 msg 条目不 re-ACK mid=' + d.id +
          ' from=' + d.from + ' kind=' + dupMeta.kind);
        return;
      }
      if (dupMeta && dupMeta.inboxName &&
          !fs.existsSync(path.join(inbox,
            path.basename(dupMeta.inboxName))))
        console.error('警告：重复消息的 inbox 文件缺失 mid=' + d.id +
          ' from=' + d.from + ' inbox=' + dupMeta.inboxName +
          '（可能已被消费删除；仍 re-ACK）');
      console.error('[daemon] 重复消息 re-ACK mid=' + d.id +
        ' from=' + d.from +
        (dupMeta && dupMeta.inboxName
          ? ' inbox=' + dupMeta.inboxName : ' inbox=-'));
      let ackP = null, readP = null;
      try { ackP = ackPayload(d, identity); }
      catch (e) { fail('daemon-pairwise', '警告：发送 ACK 失败 (pairwise duplicate)', e); }
      if (ackP && dupGate.allow('ack', d.id, d.from, peers))
        client.publish(topic, ackP, { qos: 1 });
      if (readEnabled) {
        try { readP = readPayload(d, identity); }
        catch (e) { fail('daemon-pairwise', '警告：发送已读回执失败 (pairwise read, duplicate)', e); }
        if (readP && dupGate.allow('read', d.id, d.from, peers))
          try { client.publish(topic, readP, { qos: 1 }); }
          catch (e) { fail('daemon-pairwise', '警告：发送已读回执失败 (pairwise read, duplicate)', e); }
      }
      failLog.reset('daemon-pairwise|');
      return;
    }
    // Record dedup only after the inbox write succeeds (see group
    // path): a failed write must stay retryable, never ACKed away.
    let inboxName;
    try { inboxName = writeInbox(d.from, plain, null, d.id); }
    catch (e) { fail('daemon-pairwise', '消息写 inbox 失败，不回 ACK', e); return; }
    dedup.check(d.id, { from: d.from, kind: 'msg', inboxName });
    client.publish(topic, ackPayload(d, identity), { qos: 1 });
    if (readEnabled)
      try { client.publish(topic, readPayload(d, identity), { qos: 1 }); }
      catch (e) { console.error('警告：发送已读回执失败（' + require('./err-label').brokerErrLabel(e) + '）'); }
    failLog.reset('daemon-pairwise|');
  }
  unbindClient = bindClient(client);

  // Publish write-ahead-queued items FIFO (pairwise: one item; group:
  // optional rotation distribution first, then the room message).
  // First verified ACK (pairwise peer, or any approved group member)
  // counts as delivered and drops the queue item.
  async function doSendItems(items, batch) {
    const t0 = Date.now();
    const mainId = items[items.length - 1].id;
    const currentIds = new Set(items.map(i => i.id));
    let queued = false;
    if (queue) {
      try {
        // Rotation and body must fit together and land in FIFO order
        // in one durable write.
        enqueueMessages(queue, items, batch?.checkBatch);
        queued = true;
      } catch (e) {
        console.error('警告：入队失败，' + (connected && !batch ? '改为直接发送' : '未发送') +
          '（' + require('./err-label').brokerErrLabel(e) + '）');
      }
    }
    let accepted = queued || connected;
    if (batch) {
      if (!queued && !require('./outbox').canSendGroupDirect(batch, keysDir))
        accepted = false;
      if (accepted) {
        try { batch.commit(); }
        catch (e) {
          accepted = false;
          console.error('保存群密钥状态失败，停止发布（' + require('./err-label').brokerErrLabel(e) + '）');
        }
      }
    }
    if (!connected || !accepted) {
      return { ok: true, acked: false, queued, status: queued ? 'queued' : 'no-ack',
        unknown: false, id: mainId, ids: items.map(i => i.id),
        attempts: 0, ms: Date.now() - t0 };
    }
    if (queue && queued) {
      const deadline = Date.now() + flushBudgetMs + 4 * ackTimeoutMs;
      let r;
      for (;;) {
        r = await flushQueue(queue, { publish, waitAck,
          timeoutMs: ackTimeoutMs, budgetMs: flushBudgetMs,
          shouldStop: () => !connected || shuttingDown,
          onSent, ackInfoFor, roomEpoch, ensureDistribution,
          retriesForItem: (item) => currentIds.has(item.id) ? 3 : 0 });
        if (r.sent.includes(mainId) || r.dropped.includes(mainId) ||
            !connected || shuttingDown) break;
        if (!queue.itemState(mainId).stillQueued) break;
        const delay = nextFlushDelayMs(queue);
        if (delay === null || Date.now() + Math.min(delay, 5000) > deadline) break;
        await new Promise(res => setTimeout(res, Math.min(Math.max(delay, 250), 5000)));
        if (!connected || shuttingDown) break;
      }
      // Ack-semantics batch: only flush's sent list proves delivery.
      // A queue item that vanished without landing in sent (another
      // process removed it, external edit, isolation) is unknown --
      // never inferred acked from disappearance.
      const acked = r.sent.includes(mainId);
      const { stillQueued, deadLetter: dead } = queue.itemState(mainId);
      const status = acked ? 'acked'
        : (r.dropped.includes(mainId) || dead) ? 'dropped'
        : stillQueued ? 'queued' : 'unknown';
      if (status === 'unknown') {
        console.error('警告：队列条目消失但未收到 ACK，状态 unknown' +
          ' mid=' + mainId + ' to=' + items[items.length - 1].to);
        sentLog({ mid: mainId, to: items[items.length - 1].to,
          ackedBy: null, status: 'unknown', ms: Date.now() - t0 });
      }
      if (acked) sent++;
      return { ok: true, acked, queued: status === 'queued', status,
        unknown: status === 'unknown',
        ackedBy: (r.ackInfo && r.ackInfo[mainId] &&
          r.ackInfo[mainId].ackedBy) || null,
        queue: { remaining: r.remaining, sent: r.sent,
          dropped: r.dropped, stillQueued, deadLetter: dead },
        id: mainId, ids: items.map(i => i.id),
        attempts: acked ? 1 : 4, ms: Date.now() - t0 };
    }
    let acked = true, attempts = 0, ackedBy = null;
    for (const item of items) {
      const itemT0 = Date.now();
      const r = await sendWithRetry({ id: item.id, text: item.text,
        from: item.from || self, timeoutMs: ackTimeoutMs, publish, waitAck,
        expectFrom: item.to,
        kind: item.to.startsWith('room:') ? 'group' : 'pairwise',
        room: item.to.startsWith('room:') ? item.to.slice(5) : null,
        ackInfoFor });
      attempts = r.attempts;
      if (!r.acked) acked = false;
      else {
        if (item.id === mainId) ackedBy = r.ackedBy || null;
        sentLog({ mid: item.id, to: item.to, ackedBy: r.ackedBy,
          kind: item.to.startsWith('room:') ? 'group' : 'pairwise',
          status: 'acked', ms: Date.now() - itemT0 });
      }
    }
    if (acked) sent++;
    return { ok: true, acked, queued: false,
      status: acked ? 'acked' : 'no-ack', unknown: false, ackedBy,
      id: mainId, ids: items.map(i => i.id), attempts,
      ms: Date.now() - t0 };
  }

  async function doSend(body, to, scope) {
    const target = to || peer;
    if (!peers.includes(target)) throw new Error('unknown peer: ' + target);
    const mid = crypto.randomUUID();
    const state = visibility.loadVisibilityState(visibilityFile);
    const text = visibility.encryptPrivateMessage({ body,
      scope: visibility.normalizeScope(scope || process.env.MB_SCOPE),
      peer: target,
      ownerVisible: visibility.ownerVisibleFor(state, target),
      keys, self, meta: { id: mid, ts: new Date().toISOString() } });
    return doSendItems([{ id: mid, from: self, to: target, text }]);
  }
  // Toggle project-private ownerVisible for a peer: persist state,
  // audit metadata, emit the signed event wrapped for peer + owner
  // (always, even when closing — metadata only, no body).
  async function doVisibility(peerName, ownerVisible) {
    const target = peerName || peer;
    if (!peers.includes(target)) throw new Error('unknown peer: ' + target);
    const state = visibility.loadVisibilityState(visibilityFile);
    visibility.setOwnerVisible(state, target, ownerVisible, self);
    visibility.saveVisibilityState(visibilityFile, state);
    try { audit.record({ type: 'visibility-change', actor: self,
      scope: 'project-private', ownerVisible: !!ownerVisible,
      peer: target }); }
    catch (e) { console.error('警告：visibility-change 审计记录失败 (audit, actor=' +
      self + ' scope=project-private peer=' + target + ')（' + require('./err-label').brokerErrLabel(e) + '）'); }
    const mid = crypto.randomUUID();
    const text = visibility.encryptVisibilityChange({ peer: target,
      ownerVisible, keys, self,
      meta: { id: mid, ts: new Date().toISOString() } });
    const r = await doSendItems(
      [{ id: mid, from: self, to: target, text }]);
    return { ...r, ownerVisible: !!ownerVisible, peer: target };
  }

  // Room send; rotate = init|join|leave|periodic|compromise with
  // members = NEW member set (empty body + rotate = rotate-only).
  async function doGroupSend(body, opts = {}) {
    if (!group) throw new Error('群模式未启用（未设置 MB_ROOM/MB_ROOMS）');
    // Explicit room must exist — never fall back to another room.
    // Only an absent room defaults to primary; an explicit null /
    // non-string is malformed and must error, never fall back.
    const ctx = opts.room === undefined
      ? group : groupwire.groupForRoom(openedRooms, opts.room);
    if (!ctx) throw new Error('unknown room: ' + opts.room);
    const batch = groupwire.stageGroupSend(ctx, queue, body, {
      rotate: opts.rotate || null,
      members: opts.members || undefined,
      ownerAuth: opts.ownerAuth || undefined,
    });
    // An inbound rotation can update ctx while we wait for the ACK.
    // The receipt describes this batch, while status reports the live ring.
    const r = await doSendItems(batch.items, batch);
    const receipt = r.status === 'no-ack' && r.attempts === 0
      ? { room: ctx.room, epoch: ctx.ring.currentEpoch, members: [...ctx.ring.members] }
      : { room: ctx.room, epoch: batch.epoch, members: batch.members };
    // Rotation may have changed epoch/members: converge presence
    // subscriptions now instead of waiting for the sync timer.
    syncPresenceSubscriptions();
    publishPresence();
    return { ...r, group: receipt };
  }

  const ipcLimiter = createIpcConnectionLimiter();
  const server = net.createServer((sock) => {
    // G50: bounded connections; excess is destroyed at once,
    // admitted connections are unaffected.
    const releaseConn = ipcLimiter.tryAcquire();
    if (!releaseConn) { try { sock.destroy(); } catch (e) {} return; }
    // G55: StringDecoder like the client end — multi-byte
    // sequences split across chunks decode whole, and a
    // residual incomplete sequence at end/close is a fixed
    // error, never silently dropped (half-close can still be
    // answered; a full close logs fixed wording, no content).
    const decoder = createIpcDecoder();
    let buf = '', bufBytes = 0, handled = false;
    // First line must complete within the deadline (generous
    // for a legitimate slow client); cleared on the first line
    // so a long send reply is never cut by it.
    const clearFirstLine = armFirstLineTimeout(sock);
    sock.on('end', () => {
      if (handled) return;
      handled = true;
      clearFirstLine();
      const error = decoder.residual()
        ? 'incomplete utf-8' : 'incomplete request';
      try { sock.end(JSON.stringify({ ok: false, error }) + '\n'); }
      catch (e) {}
    });
    sock.on('close', () => {
      clearFirstLine(); releaseConn();
      if (handled) return;
      const residual = decoder.residual();
      if (buf || residual)
        console.error('[daemon] IPC 连接在请求完成前关闭（' +
          (residual ? 'incomplete utf-8' : 'incomplete request') +
          '），已丢弃');
    });
    sock.on('data', async (chunk) => {
      // One request per connection: later chunks must not re-dispatch
      // the first line (a second send would duplicate the message).
      if (handled) return;
      bufBytes += chunk.length;
      if (bufBytes > IPC_MAX_BYTES && buf.indexOf('\n') < 0) {
        handled = true;
        clearFirstLine();
        sock.end(JSON.stringify({ ok: false, error: 'request too large' }) + '\n');
        return;
      }
      buf += decoder.write(chunk);
      const i = buf.indexOf('\n');
      if (i < 0) return;
      handled = true;
      clearFirstLine();
      let req;
      try { req = JSON.parse(buf.slice(0, i)); }
      catch (e) { sock.end(JSON.stringify({ ok: false, error: 'bad json' }) + '\n'); return; }
      const reply = (obj) => { try { sock.end(JSON.stringify(obj) + '\n'); } catch (e) {} };
      try {
        // IPC shape guard (batch G30): a non-object req / non-string
        // cmd gets a fixed error, never a raw property-access throw
        // echoed back by the catch-all below.
        if (!req || typeof req !== 'object' || Array.isArray(req) ||
            typeof req.cmd !== 'string' || !req.cmd)
          return reply({ ok: false, error: 'bad request' });
        if (req.cmd === 'ping') return reply({ ok: true, connected,
          health: healthSnapshot(), proxy: proxyStatus() });
        if (req.cmd === 'status') {
          // Refresh + roster sync before assembling status so
          // presence/group member lists never disagree in one reply.
          syncPresenceSubscriptions();
          const summary = queue ? queue.summary() : null;
          return reply({ ok: true, connected,
          health: healthSnapshot(), proxy: proxyStatus(),
          startedAt, received, sent, lastPeerBinding, peers, peer,
          supervised: envBool(process.env, 'MB_SUPERVISED', false),
          // Self-reported guardian source as loaded at boot, so a
          // local reinstall check verifies the daemon's actual
          // value instead of re-reading the env file.
          guardianSource: presenceCfg.guardianSource,
          supervisor: readSupervisorStatus(socketPath),
          requireBinding: requireBindingFromEnv(),
          queueRemaining: summary ? summary.remaining : null,
          queueByRecipient: summary ? summary.byRecipient : null,
          codeVersion: codeVersion(),
          modulesVersion: modulesVersion(),
          inbox: (() => { try {
            const u = inboxCache.usage(), lim = inboxLimits();
            const pct = Math.max(u.files / lim.maxFiles,
              u.bytes / lim.maxBytes) * 100;
            return { files: u.files, bytes: u.bytes,
              usagePct: Math.round(pct * 10) / 10,
              warning: pct >= 80, overflow: u.overflow === true };
          } catch (e) { return null; } })(),
          presence: presenceCfg.enabled
            ? presenceTracker.snapshot(rosterMembers) : null,
          selfPresence: presenceCfg.enabled
            ? presencePub.currentState().state : null,
          visibility: visibility.loadVisibilityState(visibilityFile).peers,
          group: group ? { room: group.room,
            epoch: (groupwire.refresh(group), group.ring.currentEpoch),
            members: group.ring.members,
            authChain: { length: (group.ring.authChain || []).length,
              tableEpoch: group.ring.tableEpoch || 0,
              stats: groupwire.authChainStats(group.room) },
            approved: groupwire.approvedMembers(group) } : null,
          roomsSource: openedRooms.source,
          identities,
          roomIdentities: Object.fromEntries(
            openedRooms.identities || []),
          rooms: [...openedRooms.groups.values()].map(g => ({
            room: g.room, identity: g.self,
            epoch: (groupwire.refresh(g), g.ring.currentEpoch),
            members: g.ring.members,
            authChain: { length: (g.ring.authChain || []).length,
              tableEpoch: g.ring.tableEpoch || 0,
              stats: groupwire.authChainStats(g.room) },
            approved: groupwire.approvedMembers(g) })) });
        }
        if (req.cmd === 'stop') {
          reply({ ok: true });
          // Exit 0 is the supervisor's "intentional, do not restart"
          // signal; signal exits use 128+signo so they do restart.
          setTimeout(() => shutdown(0, 'ipc-stop'), 50);
          return;
        }
        if (req.cmd === 'visibility') {
          if (typeof req.ownerVisible !== 'boolean')
            return reply({ ok: false,
              error: 'visibility needs ownerVisible boolean' });
          // G50: same chain + gate as send (fixed small charge),
          // reply still waits for the chain work to complete —
          // a toggle can neither overtake a queued send nor be
          // overtaken by one.
          const queued = sendChain.enqueue(VISIBILITY_GATE_BYTES,
            () => doVisibility(req.peer, req.ownerVisible));
          if (!queued) return reply({ ok: false, error: 'send queue full' });
          try { return reply(await queued.run); }
          finally { queued.release(); }
        }
        if (req.cmd === 'presence') {
          for (const { pub } of presencePubs)
            pub.setAgent(req.state || null,
              { blockedReason: req.blockedReason, ttlMs: req.ttlMs });
          publishPresence();
          return reply({ ok: true,
            selfPresence: presencePub.currentState().state });
        }
        if (req.cmd === 'member-resync') {
          if (!group) return reply({ ok: false,
            error: 'group mode not enabled' });
          if (req.room !== undefined &&
              (typeof req.room !== 'string' ||
               !/^[A-Za-z0-9_-]{1,64}$/.test(req.room)))
            return reply({ ok: false, error: 'room invalid' });
          const ctx = req.room === undefined
            ? group : groupwire.groupForRoom(openedRooms, req.room);
          if (!ctx) return reply({ ok: false,
            error: 'unknown room: ' + req.room });
          const mreq = groupwire.buildMemberResyncRequest(ctx);
          client.publish(topic, JSON.stringify({ from: ctx.self,
            id: crypto.randomUUID(), ts: new Date().toISOString(),
            text: mreq.text }), { qos: 1 });
          console.error('[member-resync] 房间 ' + ctx.room +
            ' 手动请求当前 epoch 群密钥（本地 epoch ' +
            ctx.ring.currentEpoch + '）');
          return reply({ ok: true, room: ctx.room,
            epoch: ctx.ring.currentEpoch });
        }
        if (req.cmd === 'send' || req.cmd === 'group-rotate') {
          const body = req.body === undefined ? '' : req.body;
          if (typeof body !== 'string' || body.length > 512 * 1024)
            return reply({ ok: false, error: 'body missing/too large' });
          if (req.room !== undefined &&
              (typeof req.room !== 'string' ||
               !/^[A-Za-z0-9_-]{1,64}$/.test(req.room)))
            return reply({ ok: false, error: 'room invalid' });
          if (req.room !== undefined && req.to !== undefined)
            return reply({ ok: false,
              error: 'to and room cannot both be set' });
          const isGroup = req.cmd === 'group-rotate' || !!req.group || req.room !== undefined;
          if (req.cmd === 'group-rotate' && !req.rotate)
            return reply({ ok: false, error: 'group-rotate needs rotate reason' });
          if (!isGroup && !body)
            return reply({ ok: false, error: 'body missing/too large' });
          // Serialize sends so FIFO order matches call order, bounded
          // by the send gate so a stuck broker cannot pile unbounded
          // closures (each capturing its body) onto the chain.
          const queued = sendChain.enqueue(Buffer.byteLength(body),
            () => isGroup
              ? doGroupSend(body, { rotate: req.rotate, members: req.members, ownerAuth: req.ownerAuth, room: req.room })
              : doSend(body, req.to, req.scope));
          if (!queued) return reply({ ok: false, error: 'send queue full' });
          try { return reply(await queued.run); }
          finally { queued.release(); }
        }
        return reply({ ok: false, error: 'unknown cmd' });
      } catch (e) {
        // Catch-all (batch G30): fixed wording + error class only.
        // e.message can carry paths/values from deep in a handler.
        // Name-only whitelist: a forged e.code matching the label
        // pattern would otherwise echo straight back, and a hostile
        // name getter must not throw inside the catch itself.
        let label = 'unknown';
        try {
          if (e && typeof e.name === 'string' && e.name.length <= 64 &&
              /^[A-Za-z]*Error$/.test(e.name)) label = e.name;
        } catch (err) { label = 'unknown'; }
        return reply({ ok: false,
          error: 'internal error (' + label + ')' });
      }
    });
    sock.on('error', () => {});
  });

  // G50: wait for the offline-presence publish callback (qos 1
  // PUBACK) up to SHUTDOWN_PUBLISH_TIMEOUT_MS, then force
  // end/exit — the old fire-and-forget publish raced
  // client.end(true)+exit and the offline record could be lost,
  // leaving peers to wait out a stale heartbeat. First shutdown
  // wins (a second signal during the wait changes neither the
  // reason nor the exit code: SIGTERM 143 / SIGINT 130 / IPC
  // stop 0 are preserved exactly).
  let shutdownStarted = false;
  function shutdown(code, reason) {
    if (shutdownStarted) return;
    shutdownStarted = true;
    shuttingDown = true;
    mainSubackGuard.invalidate();
    if (reconnectTimer) clearTimeout(reconnectTimer);
    console.error('[daemon] 退出 reason=' + (reason || 'shutdown') +
      ' code=' + code + ' pid=' + process.pid + ' ' +
      new Date().toISOString());
    // Stop taking IPC first: no new work races the exit wait.
    try { server.close(); } catch (e) {}
    // Only unlink our own socket: if another daemon has since
    // taken the path (dev+ino differ), its socket must survive
    // our exit. No identity recorded = we never listened = the
    // file at the path is not ours to delete.
    try {
      const r = unlinkOwnSocket(socketPath, socketIdentity);
      if (r === 'not-ours' || r === 'restored')
        console.error('[daemon] socket 已非本进程所有，不 unlink (' +
          socketPath + ')');
      else if (r === 'stranded')
        console.error('[daemon] socket 已非本进程所有且路径被占，' +
          '隔离文件保留待人工核 (' + socketPath + '.stale-*)');
    } catch (e) {
      if (!e || e.code !== 'ENOENT')
        warnUnlink(socketPath, e, '[daemon] socket 文件');
    }
    releaseDaemonLock(daemonLockPath);
    const finish = () => {
      try { if (client) client.end(true); } catch (e) {}
      process.exit(code);
    };
    if (!(presenceCfg.enabled && health.brokerConnected)) return finish();
    // IPC stop is intentional: say so in the signed offline payload
    // (the supervisor records it in the state file too, but no
    // heartbeat follows to carry that), so it is never shown as an
    // accidental stale/offline.
    const supOverride = reason === 'ipc-stop'
      ? { ...readSupervisorStatus(socketPath),
          intentionalStop: true, stopReason: 'ipc-stop' } : undefined;
    publishWithTimeout((cb) => {
      let pending = presencePubs.length;
      if (!pending) return cb();
      for (const { ctx, identity, pub } of presencePubs) {
        client.publish(presenceTopicFor(identity, pub.epoch, ctx),
          pub.offlinePayload(Date.now(), supOverride),
          { qos: 1, retain: true }, (e) => {
            if (e) console.error('警告：发送离线 presence 失败 (offline presence)（' +
              require('./err-label').brokerErrLabel(e) + '）');
            if (--pending === 0) cb();
          });
      }
    }).then((how) => {
      if (how === 'timeout')
        console.error('警告：离线 presence publish 回调超时 ' +
          SHUTDOWN_PUBLISH_TIMEOUT_MS + 'ms，强制退出 (offline presence)');
      finish();
    }, (e) => {
      console.error('警告：发送离线 presence 失败 (offline presence)（' +
        require('./err-label').brokerErrLabel(e) + '）');
      finish();
    });
  }
  process.on('SIGTERM', () => shutdown(143, 'SIGTERM'));
  process.on('SIGINT', () => shutdown(130, 'SIGINT'));
  // Leave the reason in daemon.log instead of a bare stack; the
  // supervisor records code/signal and decides about restarting.
  process.on('uncaughtException', (e) => {
    console.error('[daemon] 退出 reason=uncaughtException code=1 pid=' +
      process.pid + ' ' + new Date().toISOString() + '\n' +
      require('./err-label').stackLabel(e));
    process.exit(1);
  });
  process.on('unhandledRejection', (e) => {
    console.error('[daemon] 退出 reason=unhandledRejection code=1 pid=' +
      process.pid + ' ' + new Date().toISOString() + '\n' +
      require('./err-label').stackLabel(e));
    process.exit(1);
  });

  server.maxConnections = IPC_MAX_CONNECTIONS;
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
  // Belt over the lock: an old-version daemon (no lock) may still
  // answer on the socket. Ping first; a live answer means refuse
  // (exit 0, no restart loop) instead of unlinking its socket.
  // Only a non-answering socket file is stale and cleared, with
  // its identity re-checked right before unlink.
  (async () => {
    // clearStaleSocket pings again after stat (see its comment):
    // a live answer or an ino change across the ping means a
    // successor owns the path now — refuse, never unlink it.
    let cleared;
    try { cleared = await clearStaleSocket(socketPath); }
    catch (e) {
      warnUnlink(socketPath, e, '[daemon] socket 文件');
      cleared = 'absent';
    }
    if (cleared === 'alive' || cleared === 'changed') {
      console.error('[daemon] socket 已有 daemon 应答或已被接管（' +
        socketPath + '），本进程退出、不抢 socket');
      releaseDaemonLock(daemonLockPath);
      process.exit(0);
    }
    server.listen(socketPath, () => {
      try {
        const st = fs.statSync(socketPath);
        socketIdentity = { dev: st.dev, ino: st.ino };
      } catch (e) { socketIdentity = null; }
      try { fs.chmodSync(socketPath, 0o600); }
      catch (e) {
        console.error('[daemon] 警告：socket chmod 0600 失败 (' +
          socketPath + ')：' + require('./err-label').brokerErrLabel(e));
      }
      console.error('[daemon] 监听 ' + socketPath);
    });
  })().catch((e) => {
    console.error('错误：daemon socket 启动失败：' +
      require('./err-label').brokerErrLabel(e));
    releaseDaemonLock(daemonLockPath);
    process.exit(1);
  });
  server.on('error', (e) => {
    console.error('错误：daemon socket 失败：' + e.message); process.exit(1);
  });
}

// Strict CLI send parsing: --group/--rotate must reach the IPC
// request; an unrecognized flag is an error, never a silent pairwise
// send to MB_PEER (usage advertised --group before it was parsed).
const ROTATE_REASONS = ['init', 'join', 'leave', 'periodic', 'compromise'];
function parseSendArgs(args) {
  // G28 (G26口径): non-array/oversized/non-string/duplicate input
  // throws TypeError with fixed wording — never process.exit and
  // never echo the unknown token (it may be a pasted secret).
  if (!Array.isArray(args) || args.length > 256)
    throw new TypeError('args must be an array of at most 256 strings');
  const out = { autostart: false, group: false, rotate: null, to: null, room: null };
  const seen = new Set();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (typeof a !== 'string')
      throw new TypeError('args items must be strings');
    if (a !== '--autostart' && a !== '--group' && a !== '--rotate' && a !== '--to' && a !== '--room')
      throw new TypeError('未知参数');
    if (seen.has(a)) throw new TypeError('重复参数：' + a);
    seen.add(a);
    if (a === '--autostart') out.autostart = true;
    else if (a === '--group') out.group = true;
    else if (a === '--room') {
      // Multi-room target: implies group send to exactly this
      // room; daemon errors on unknown room, never falls back.
      const v = args[++i];
      if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(v))
        throw new TypeError('--room 需要合法房间名');
      out.room = v;
      out.group = true;
    } else if (a === '--to') {
      // Pairwise target: without this the CLI silently sent to
      // the daemon's default MB_PEER regardless of caller intent.
      const v = args[++i];
      if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(v))
        throw new TypeError('--to 需要合法 peer 名');
      out.to = v;
    } else {
      const v = args[++i];
      if (typeof v !== 'string' || !ROTATE_REASONS.includes(v))
        throw new TypeError('--rotate 需要 ' + ROTATE_REASONS.join('|'));
      out.rotate = v;
      out.group = true;
    }
  }
  if (out.to && out.room)
    throw new TypeError('--to 与 --room 不能同时使用');
  return out;
}

// Full usage, named in every extra-argument failure so a mistyped
// invocation (e.g. `stop` followed by a comment-like token) fails
// loudly instead of silently running the subcommand.
const DAEMON_USAGE = '用法: node client/daemon.js [supervise|ping|status|stop' +
  '|presence ready|working|blocked|transport-only [blockedReason]' +
  '|visibility on|off|status [peer]' +
  '|send [--autostart] [--to <peer>] [--group] [--room <room>] [--rotate ' + ROTATE_REASONS.join('|') + ']' +
  '|resync [--room <room>]]';
// Extra positional arguments are an error, never silently dropped:
// checked before any action (in particular before supervise starts
// a supervisor/serve process or stop reaches a running daemon).
function rejectExtraArgs(cmd, extra) {
  if (!extra.length) return;
  console.error('错误：daemon.js ' + cmd + ' 多余参数 ' +
    extra.length + ' 个。' + DAEMON_USAGE);
  process.exit(1);
}

async function cli() {
  const cmd = process.argv[2];
  const socketPath = socketPathFromEnv();
  if (!cmd) return serve();
  if (cmd === 'supervise') {
    rejectExtraArgs(cmd, process.argv.slice(3));
    process.exit(await supervise());
  }
  if (cmd === 'ping' || cmd === 'status' || cmd === 'stop') {
    rejectExtraArgs(cmd, process.argv.slice(3));
    try {
      const r = await request(socketPath, { cmd }, 5000);
      console.log(JSON.stringify(r));
      process.exit(r && r.ok ? 0 : 1);
    } catch (e) {
      console.error('daemon 未运行：' + e.message); process.exit(1);
    }
  }
  if (cmd === 'presence') {
    rejectExtraArgs(cmd, process.argv.slice(5));
    const state = process.argv[3];
    if (!state) { console.error('用法: daemon.js presence ready|working|blocked|transport-only [blockedReason]'); process.exit(1); }
    const r = await request(socketPath, { cmd: 'presence', state,
      blockedReason: process.argv[4] || null }, 5000);
    console.log(JSON.stringify(r)); process.exit(r && r.ok ? 0 : 1);
  }
  if (cmd === 'visibility') {
    rejectExtraArgs(cmd, process.argv.slice(5));
    const arg = process.argv[3];
    if (arg === 'status' || !arg) {
      const r = await request(socketPath, { cmd: 'status' }, 5000);
      try {
        console.log(require('./visibility').formatVisibilityStatus(
          r && r.visibility, process.argv[4] || null, r && r.peers));
      } catch (e) { console.error('错误：' + e.message); process.exit(1); }
      process.exit(r && r.ok ? 0 : 1);
    }
    if (arg !== 'on' && arg !== 'off') {
      console.error('用法: daemon.js visibility on|off|status [peer]');
      process.exit(1);
    }
    const r = await request(socketPath, { cmd: 'visibility',
      ownerVisible: arg === 'on', peer: process.argv[4] || null }, 30000);
    console.log(JSON.stringify(r)); process.exit(r && r.ok ? 0 : 1);
  }
  if (cmd === 'resync') {
    // Manual member resync (§8.2): ask the room for the current
    // epoch key. Optional --room <room>; no body.
    const args = process.argv.slice(3);
    let room;
    if (args.length === 2 && args[0] === '--room' &&
        /^[A-Za-z0-9_-]{1,64}$/.test(args[1])) room = args[1];
    else if (args.length) {
      console.error('错误：用法: daemon.js resync [--room <room>]');
      process.exit(1);
    }
    try {
      const r = await request(socketPath,
        { cmd: 'member-resync', room }, 10000);
      console.log(JSON.stringify(r));
      process.exit(r && r.ok ? 0 : 1);
    } catch (e) {
      console.error('daemon 未运行：' + require('./err-label').brokerErrLabel(e)); process.exit(1);
    }
  }
  if (cmd === 'send') {
    let sendOpts;
    try { sendOpts = parseSendArgs(process.argv.slice(3)); }
    catch (e) {
      console.error('错误：' + e.message +
        '。用法: daemon.js send [--autostart] [--to <peer>] [--group] [--room <room>] [--rotate ' +
        ROTATE_REASONS.join('|') + ']');
      process.exit(1);
    }
    const body = fs.readFileSync(0, 'utf8');
    if (!envBool(process.env, 'MB_DAEMON', true)) {
      console.error('daemon 已禁用（MB_DAEMON=0）'); process.exit(1);
    }
    if (!(await daemonRunning(socketPath))) {
      if (!sendOpts.autostart) {
        console.error('daemon 未运行（加 --autostart 自动启动）');
        process.exit(1);
      }
      if (!(await autostart(socketPath))) {
        console.error('daemon 启动失败，见 daemon.log'); process.exit(1);
      }
    }
    const r = await request(socketPath, { cmd: 'send', body,
      group: sendOpts.group, rotate: sendOpts.rotate,
      room: sendOpts.room || undefined,
      to: sendOpts.to || undefined });
    if (!r || !r.ok) {
      console.error('错误：daemon 发送失败：' + (r && r.error)); process.exit(1);
    }
    if (envBool(process.env, 'MB_TIMING', false))
      console.error('[耗时] daemon 发送 ' + r.ms + 'ms');
    // mid on stderr for sent.jsonl/inbox reconciliation; stdout
    // keeps the single status token existing callers parse.
    console.error('mid=' + (r.id || '-') + ' status=' +
      (r.status || (r.acked ? 'acked' : r.queued ? 'queued' : 'no-ack')) +
      (r.ackedBy ? ' ackedBy=' + r.ackedBy : ''));
    if (r.acked) { console.log('acked'); process.exit(0); }
    if (r.queued) { console.log('queued'); process.exit(4); }
    if (r.unknown || r.status === 'unknown') {
      console.log('unknown'); process.exit(4);
    }
    console.log('no-ack'); process.exit(4);
  }
  console.error(DAEMON_USAGE);
  process.exit(1);
}

if (require.main === module) {
  cli().catch((e) => { console.error('错误：' + e.message); process.exit(1); });
}
module.exports = { socketPathFromEnv, request, daemonRunning, autostart, rotateLogFile,
  IPC_MAX_BYTES, IPC_REQUEST_TIMEOUT_MAX_MS, createSendGate,
  createPresenceLedger, createMainSubackGuard, SUBACK_TIMEOUT_MS,
  subackRefused, createSendChain, VISIBILITY_GATE_BYTES,
  createHealthPollGuard, publishWithTimeout,
  SHUTDOWN_PUBLISH_TIMEOUT_MS, IPC_MAX_CONNECTIONS,
  IPC_FIRST_LINE_TIMEOUT_MS, createIpcConnectionLimiter,
  armFirstLineTimeout, createIpcDecoder,
  supervise, supervisorConfigFromEnv, restartDelayMs, supervisorPaths, codeVersion,
  modulesVersion,
  readSupervisorStatus, readSupervisorStateFile, keepalive,
  acquireSupervisorLock, releaseSupervisorLock,
  acquireDaemonLock, releaseDaemonLock, pidIsDaemon,
  procStartTicks, parseLockHolder,
  clearStaleSocket, unlinkOwnSocket,
  parseSendArgs, DAEMON_USAGE };
