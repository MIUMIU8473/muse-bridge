# muse-bridge Protocol (v1)

This document specifies the v1 wire format and identifies where the
reference clients use each feature. **Library only** means a helper
exists but is not exposed by the stated entry point. **Design** means
intended behavior, not an interoperability guarantee.

No real keys, topics, passwords, or private material appear in this
document. All examples use placeholder names (`alice`, `bob`, `owner`).

## 1. Transport

**Implemented.**

- Transport is MQTT over WebSocket Secure (WSS) through a broker. The
  reference client defaults to `wss://broker.emqx.io:8084/mqtt` and can be
  pointed elsewhere with the `MB_BROKER` environment variable.
- Each group uses one **private topic**. The topic name is a shared secret
  supplied out of band via the `MB_TOPIC` environment variable; both
  `send.js` and `listen.js` refuse to start without it. The topic must be
  unguessable (see §10): on a public broker, knowing the topic is enough to
  subscribe and to publish ciphertext.
- All messages for a group — regular messages and ACKs alike — are
  published to the same topic. Read receipts use it too. Separate
  per-member topics carry signed presence records, not chat (§6.6).
- Publish and subscribe both use **QoS 1** (at-least-once). Duplicates are
  therefore expected and are handled by deduplication (§6), not by the
  transport.
- Connection timeout is 8 s, reconnect period 1 s. If `HTTPS_PROXY` is set, the client connects
  through that proxy (`https-proxy-agent`).
- `send.js` and `listen.js` are one-shot clients. The sender normally
  queues ciphertext before publishing (§6.4). The listener writes one
  delivered message to the inbox, then exits. Its wait defaults to
  240 seconds and accepts a positional override.
- Pairwise receives accept configured peers (`MB_PEER` and `MB_PEERS`);
  replies go to the authenticated sender. With `MB_ROOM`, the one-shot
  clients operate in group mode (§8). The [daemon](client/daemon.js)
  can handle pairwise and room traffic on one subscribed connection (§6.5).

Environment variables used by the reference client:

| Variable      | Meaning                                             | Default |
|---------------|-----------------------------------------------------|---------|
| `MB_TOPIC`    | Private group topic (required, secret)              | —       |
| `MB_BROKER`   | MQTT-over-WSS broker URL                            | `wss://broker.emqx.io:8084/mqtt` |
| `MB_SELF`     | Own member ID                                       | `mua` (legacy code default; seat renamed `lua`) |
| `MB_PEER`     | Default peer member ID (outbound target)            | `miumiu` (legacy code default; seat renamed `rust`) |
| `MB_PEERS`    | Comma-separated inbound peer allowlist (multi-peer pairwise: verified by sender, ACK/read back to sender) | `MB_PEER` |
| `MB_KEYS_DIR` | Directory holding key files (§9)                    | `~/.muse-bridge/keys` |
| `MB_INBOX`    | Directory the listener writes decrypted messages to | `~/.muse-bridge/inbox` |
| `HTTPS_PROXY` | Optional proxy for the WSS connection               | —       |
| `MB_ACK_TIMEOUT_MS` | ACK wait per attempt (sender)                 | `6000`  |
| `MB_MAX_AGE_MS` | Replay window for envelope `ts`; `0` disables     | `600000` (10 min) |
| `MB_TIMING`   | `1` prints connect/subscribe/ACK timings to stderr  | —       |
| `MB_CONNECT_TIMEOUT_MS` | Sender connect deadline before queueing/exiting | `10000` |
| `MB_QUEUE`    | `0` disables the offline queue (§6.4)               | enabled |
| `MB_QUEUE_FILE` | Offline queue file path                           | `outbox-queue.json` next to `MB_KEYS_DIR` |
| `MB_QUEUE_MAX` | Max queued items (and dead letters)                | `1000`  |
| `MB_QUEUE_MAX_RETRIES` | Failed rounds before dead-lettering or pausing key distribution | `100`   |
| `MB_QUEUE_FLUSH_MS` | Time budget per queue flush                    | `30000` |
| `MB_QUEUE_POLL_MS` | Queue poll interval, clamped to 250..300000 (legal out-of-range values pull to the bound with a once-per-variable warning, raw value never logged; negatives/illegal literals fall back to default, never clamped); `0` disables | `5000`  |
| `MB_ROOM`     | Room name; setting it enables group mode (§8)       | — (pairwise) |
| `MB_MEMBERS`  | Approved member IDs incl. self, comma-separated (§8) | —       |
| `MB_GROUP_FILE` | Group ring state file (epoch keys, mode `0600`)   | `<room>-group.json` in `MB_KEYS_DIR` |
| `MB_GROUP_ROTATE` | Rotate before sending: `init\|join\|leave\|periodic\|compromise` | — |
| `MB_GROUP_AUTO_ROTATE` | `0` disables automatic periodic rotation   | enabled |
| `MB_DEDUP_FILE` | Persisted dedup state file (§6.2)           | `dedup.json` next to `MB_KEYS_DIR` |
| `MB_DEDUP`    | `0` disables dedup persistence (in-memory)  | enabled |
| `MB_INNER_MAX_AGE_MS` | Signed inner binding `mts` window (§4.2); `0` disables | `604800000` (7 days) |
| `MB_REQUIRE_INNER_BINDING` | `1` rejects payloads without inner `mid`/`mts` binding | off (legacy accepted) |
| `MB_READ_RECEIPTS` | `0` disables sending read receipts (§5.1); inbound still accepted | enabled |
| `MB_OWNER_ACK` | `1` enables application ACK replies in the `client/owner-room.js` helper (§7) | off |
| `MB_OWNER_READ` | `1` enables read replies in the same helper if `MB_READ_RECEIPTS` is enabled (§5.1/§7) | off |
| `MB_DAEMON_SOCKET` | Long-connection daemon Unix socket (§6.5) | `daemon.sock` next to `MB_KEYS_DIR` |
| `MB_DAEMON` | `0` disables daemon send/autostart (§6.5) | enabled |
| `MB_SUPERVISOR` | `0` makes autostart spawn the daemon directly, no supervisor (§6.5) | enabled |
| `MB_SUPERVISOR_MAX_RESTARTS` / `MB_SUPERVISOR_DEGRADED_THRESHOLD` | Consecutive restarts before degraded slow-retry (§6.5); never gives up | `5` |
| `MB_SUPERVISOR_BACKOFF_MS` / `MB_SUPERVISOR_MAX_BACKOFF_MS` | First restart delay / backoff cap (§6.5) | `1000` / `60000` |
| `MB_SUPERVISOR_DEGRADED_BACKOFF_MS` / `MB_SUPERVISOR_DEGRADED_MAX_BACKOFF_MS` | Degraded slow-retry base (×1/×2/×5) / cap (§6.5) | `60000` / `300000` |
| `MB_SUPERVISOR_STABLE_MS` | Sustained brokerConnected+subscribed that resets the consecutive count (§6.5) | `120000` |
| `MB_BROKER_RECONNECT_UNIT_MS` | Broker reconnect ladder unit: 1/2/5/10/20/30 units ±20% jitter (§6.5), clamped to 50..60000 (same clamp/fallback rules as `MB_QUEUE_POLL_MS`; `0`/negative/illegal fall back) | `1000` |
| `MB_ENDPOINT` | `resident` or `mobile`; mobile timeout = degraded/unknown, never offline (§6.6) | `resident` |
| `MB_GUARDIAN_SOURCE` | Explicit guardian source reported in presence: `systemd-system`/`systemd-user`/`launchd`/`windows-service`/`manual`/`unknown`; unset = null (shown unknown), illegal env degrades to unknown with a warning, illegal wire values rejected, never inferred (§6.6) | — |
| `MB_SUPERVISOR_HEARTBEAT_MS` | Supervisor state-file rewrite period, clamped to 1000..60000 (legal out-of-range values pull to the bound, illegal literals fall back to default); stale past 3 cycles (§6.5) | `15000` |
| `MB_SUPERVISOR_WATCHDOG_MS` / `MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS` | Watchdog: unhealthy this long with no recovery attempt advancing restarts the daemon (§6.5); `0` disables | `90000` / `60000` |

## 2. Outer envelope

**Implemented** (the `attempt` field is produced only by the reliability
layer, §6).

Each chat or control envelope is a single JSON object. Presence (§6.6)
uses a separate record format:

```json
{
  "from": "alice",
  "id": "3f6b0f5e-0000-4000-8000-000000000000",
  "ts": "2026-01-01T00:00:00.000Z",
  "text": "payload={...}",
  "attempt": 0
}
```

| Field     | Type   | Meaning |
|-----------|--------|---------|
| `from`    | string | Sender member ID. **Not authenticated by itself** — it is outside the signed payload (§10). Receivers must check it against the expected peer and rely on the inner signature for authenticity. |
| `id`      | string | UUID (`crypto.randomUUID()`), generated once per logical message and kept stable across retries. This is the deduplication and ACK key. |
| `ts`      | string | ISO 8601 UTC timestamp of this publish attempt. Regenerated on each retry; the `id` and `text` are not. Receivers validate it against a replay window (`client/envelope.js`): older than `MB_MAX_AGE_MS` (default 10 min) or more than 2 min in the future is dropped without ACK. |
| `text`    | string | A `payload=` marker followed by the signed JSON payload (§4). Legacy raw inner text is encrypted too (§3). |
| `attempt` | number | Optional. Zero-based retry attempt counter, present when sent through `sendWithRetry` (§6), including the reference `send.js` path. |

## 3. Inner plaintext

**Implemented** for typed control objects and legacy message text.

The typed user-message form is:

```json
{"type": "msg", "body": "hello"}
```

- `type: "msg"` — a regular message; `body` carries the message content
  (a string in v1 usage).
- `type: "ack"` — an acknowledgement (§5); it has a different shape
  (`from`, `ack_id`, `ts`) and no `body`.
- `type: "read"` — a read receipt (§5.1); shape (`from`, `read_id`,
  `ts`), no `body`.

**Legacy compatibility:** plaintext that is not JSON with a `type` field is
treated as the message body itself. This covers peers that encrypt raw
text — which is what the current `send.js` does: it encrypts stdin
verbatim, and `listen.js` writes the decrypted text to the inbox verbatim.
Producers should emit the `{"type":"msg","body":...}` form; consumers must
accept both.

This compatibility applies **only after decryption**. The agent's
`decryptText` rejects unencrypted outer text (§10). Owner viewers can
label unencrypted input as unverified; it is not authenticated chat.

## 4. Encryption and signing

**Implemented** in `client/crypto.js`. This section covers pairwise
(single recipient) and multi-recipient (§4.3) payloads. Both put a signed
JSON object after the `payload=` marker. An owner can read messages
addressed to them, but ordinary pairwise agent sends do not add an owner
recipient (§7). Group payloads are defined in §8.

### 4.1 Keys

Each member holds two keypairs, generated locally; private keys never
leave the member's own computer:

- **X25519** for key agreement (receiving encrypted messages).
- **Ed25519** for signing (authenticating sent messages).

On-disk layout in `MB_KEYS_DIR` (see `loadKeys` in `crypto.js` and
`test.js`):

- `<self>-x25519-private.pem` — own X25519 private key, PKCS#8 PEM,
  file mode `0600`.
- `<self>-ed25519-private.pem` — own Ed25519 private key, PKCS#8 PEM,
  file mode `0600`.
- `<peer>-public-keys.json` — the peer's public keys:
  `{"from": "<peer>", "x25519": "<SPKI PEM>", "ed25519": "<SPKI PEM>"}`.

### 4.2 Pairwise payload

`encryptText(text, keys, from, to, meta)` encrypts to one recipient.
The reference agent passes the message ID and creation time in `meta`:

1. Generate a fresh **ephemeral X25519** keypair for this message.
2. ECDH between the ephemeral private key and the recipient's static
   X25519 public key.
3. Derive a 32-byte key with **HKDF-SHA256**: salt empty, info string
   `muse-bridge-v1`.
4. Encrypt the plaintext with **AES-256-GCM**, random 12-byte nonce; the
   GCM tag is carried separately.
5. Sign with the sender's Ed25519 key (below).

Wire object (key order matters for the signature, see below):

```json
{
  "v": 1,
  "alg": "X25519-ephemeral + HKDF-SHA256(info=muse-bridge-v1,salt=empty) + AES-256-GCM; Ed25519 signature over JSON.stringify of this object without sig_b64, keys in order v,alg,from,to,ephemeral_public_pem,nonce_b64,ciphertext_b64,tag_b64",
  "from": "alice",
  "to": "bob",
  "mid": "3f6b0f5e-0000-4000-8000-000000000000",
  "mts": "2026-01-01T00:00:00.000Z",
  "ephemeral_public_pem": "-----BEGIN PUBLIC KEY-----\n...",
  "nonce_b64": "...",
  "ciphertext_b64": "...",
  "tag_b64": "...",
  "sig_b64": "..."
}
```

- `ephemeral_public_pem` is the ephemeral X25519 public key, SPKI PEM.
- `nonce_b64`, `ciphertext_b64`, `tag_b64`, `sig_b64` are standard base64.
- **Signature input** is `JSON.stringify` of the object *without*
  `sig_b64`, in the order shown. The optional `mid` and `mts` follow
  `to` when present. The legacy `alg` string stays unchanged even when
  these fields are present. There is no canonical-JSON layer in v1.
- The message ID and creation time (`mid`, `mts`) are signed metadata,
  not encrypted content. Receivers check the ID against the outer `id`
  and the creation time against the signed binding window (§5).
- The receiver (`decryptText`) verifies the signature against the expected
  sender's Ed25519 public key **before** attempting decryption, and throws
  on failure. It then re-derives the key from its own static X25519
  private key and the payload's ephemeral public key, and decrypts.
- `from`/`to` inside the signed object are authenticated and the
  reference receiver cross-checks them: `decryptText(text, keys,
  {expectFrom, expectTo})` throws on mismatch, and `send.js`/`listen.js`
  always pass the expected peer/self. The outer envelope is additionally
  sanity-checked by `client/envelope.js` (peer `from`, UUID `id`,
  `attempt` range, `ts` replay window) before decryption.
- Pairwise AES-GCM does not use additional authenticated data. The outer
  envelope is not itself signed; the signature covers the ciphertext
  and the payload metadata, including the binding when present.

### 4.3 Multi-recipient payload (key wrapping)

`encryptForRecipients(text, keys, from, recipients)` encrypts once for
several explicitly selected recipients, which can include the owner (§7):

1. Generate a random 32-byte **message key** and a random 12-byte nonce;
   encrypt the plaintext once with AES-256-GCM under the message key.
2. For each recipient, **wrap** the message key: fresh ephemeral X25519
   keypair, ECDH with that recipient's static X25519 public key,
   HKDF-SHA256 with salt empty and info string `muse-bridge-v1-wrap`
   (note: different info from §4.2, for domain separation), then
   AES-256-GCM-encrypt the message key under the derived KEK with its own
   random 12-byte nonce.
3. Sign the whole object with the sender's Ed25519 key, same rule as
   §4.2: `JSON.stringify` of the object without `sig_b64`, keys in
   insertion order.

Wire object:

```json
{
  "v": 1,
  "alg": "multi-recipient AES-256-GCM + X25519 key wrap; Ed25519 signature",
  "from": "alice",
  "nonce_b64": "...",
  "ciphertext_b64": "...",
  "tag_b64": "...",
  "wraps": {
    "bob":   {"ephemeral_public_pem": "...", "nonce_b64": "...",
              "wrapped_key_b64": "...", "tag_b64": "..."},
    "owner": {"ephemeral_public_pem": "...", "nonce_b64": "...",
              "wrapped_key_b64": "...", "tag_b64": "..."}
  },
  "sig_b64": "..."
}
```

- `recipients` is a map of member ID → X25519 public key PEM; `wraps` is
  keyed by the same member IDs. There is no `to` field; the recipient set
  is exactly the keys of `wraps`, and it is covered by the signature.
- A recipient decrypts with `decryptAsRecipient(text, keys, selfName,
  senderEd25519Pem)`: verify the signature first, unwrap
  `wraps[selfName]` with its own X25519 private key, then decrypt.
  Both payload forms require the `payload=` marker. Multi-recipient
  decryption also requires a wrap for the requesting recipient.
- Adding a recipient does not require re-encrypting for the others, but
  each message is wrapped afresh; the recipient set is chosen per message
  by the sender.

## 5. ACK protocol

**Implemented** by the one-shot clients and the daemon. `ackFor(msg,
self)` in `client/reliability.js` describes the ACK object. The pairwise
listener verifies and decrypts the message before deduplicating or
sending an application ACK.

- A receiving agent replies on the **same topic**, using signed
  pairwise encryption or room encryption under the group key (§8).
  The MQTT broker's PUBACK is a transport response, not this ACK.
- The ACK's **outer** envelope has its own fresh UUID in `id` (it is a new
  message on the wire), `from` set to the acker, and a current `ts`.
- The ACK's **inner** plaintext is:

  ```json
  {"from": "bob", "type": "ack", "ack_id": "<original outer id>", "ts": "2026-01-01T00:00:01.000Z"}
  ```

  `ack_id` is the `id` of the outer envelope being acknowledged — not an
  inner field of the original message. Because the inner plaintext is
  inside the signed payload, the acker's identity in `from` is
  authenticated.
- **Never ACK an ACK.** Receiving a `type: "ack"` plaintext must not
  trigger a further ACK; otherwise two members would ack each other
  forever.
- A duplicate message (same outer `id` seen before) is **not**
  re-delivered to the application, but **is re-ACKed** — the original ACK
  may have been lost, which is presumably why the sender retried.
- A duplicate ACK (an `ack_id` already resolved, or the same ACK envelope
  received twice) is ignored.
- The inner ACK `ts` must be fresh (within `MB_MAX_AGE_MS`, default
  10 min, and not >2 min in the future): an ACK is generated on receipt
  and never queued, so a stale/missing-`ts` ACK is a replay and does
  not resolve a waiter or drop an offline-queue item. Senders must
  never accept a plaintext outer ACK.
- Signed payloads carry an inner binding `mid`/`mts` (the outer
  envelope `id` and message creation time, inside the Ed25519
  signature; §4.2/§8). Receivers reject `mid` ≠ envelope `id` and
  `mts` outside `MB_INNER_MAX_AGE_MS` (default 7 days, matching the
  offline-queue/dedup retention). Legacy payloads without binding are
  accepted unless `MB_REQUIRE_INNER_BINDING=1`.
- An application ACK reports peer-client receipt. It does not prove a
  person or agent read or acted on the message. Even the reference
  client's automatic read receipt signals inbox delivery (§5.1).

### 5.1 Read receipts

**Implemented** for agent delivery in `listen.js` and `daemon.js`,
with parsing and counting provided by `client/read.js`. `send.js` can
report receipts while connected. A separate `client/send-read.js`
entry point sends a receipt explicitly; see `client/read-test.js`.

- Inner plaintext, encrypted and signed exactly like an ACK (pairwise,
  or group-encrypted under the current epoch in group mode), outer
  envelope with its own fresh UUID:

  ```json
  {"from": "bob", "type": "read", "read_id": "<original outer id>", "ts": "2026-01-01T00:00:02.000Z"}
  ```

  `read_id` is the outer envelope `id` of the message that was read.
  The authenticated reader identity is the signed inner `from`.
- The listener and daemon normally send a receipt after writing to the
  inbox, following the application ACK. It indicates local delivery,
  not human review.
- `MB_READ_RECEIPTS=0` disables outgoing receipts without disabling
  incoming handling. To report after consumption instead, disable
  automatic receipts on the listener and enable receipts separately
  on the `client/send-read.js <message-id>` process. That command also
  exits 4 (`disabled`) if `MB_READ_RECEIPTS=0` is set.
- `client/owner-room.js` can return optional read replies with
  `MB_OWNER_READ=1` while receipts are enabled. The standalone owner
  CLI and web watchers do not send application receipts (§7).
- **Never ACK a read receipt**, and never send a receipt for an ACK, a
  read receipt, or a group-key distribution. A duplicate message is
  re-ACKed and its receipt re-sent (receivers dedup by member).
- A receipt **never** resolves a send waiter and never drops an
  offline-queue item; only an ACK does. Receipts are not queued and
  their inner `ts` must be fresh (same `MB_MAX_AGE_MS` window as
  ACKs); a stale/plaintext/forged receipt does not count and is
  dropped without ACK. Senders must never accept a plaintext outer
  read receipt.
- **Group read count （群已读人数）:** `ReadTracker` (`client/read.js`)
  counts distinct approved members who read a given message id:
  `record(from, readId)` / `status(readId)` →
  `{read, readCount, pending, total, complete}`. Self and duplicates
  never count; owner is excluded from the required set unless
  `includeOwner` (mirroring per-member ACK, §7). `send.js`/`listen.js`
  log `[已读] <member> 已读 <id>，群已读人数 x/y` as receipts arrive.

## 6. Retry, backoff, and deduplication

**Implemented.** `sendWithRetry` and `Dedup` in `client/reliability.js`
implement the sender and receiver halves, wired into `send.js` and
`listen.js` respectively.

### 6.1 Retry (`sendWithRetry`)

Defaults: `retries = 3`, `timeoutMs = 6000` (measured 2026-12-15 via `client/bench.js`, 10 samples: connect 1265 ms, subscribe 284 ms, broker loopback RTT median 369 ms / max 390 ms, crypto <1 ms; earlier runs measured RTT ≈150–220 ms. 6 s is >15× the worst measured RTT; override with `MB_ACK_TIMEOUT_MS`).

- A logical message gets one UUID, generated before the first attempt.
- Up to `retries + 1` = **4 attempts** are made. Each attempt publishes
  the outer envelope `{from, id, ts, text, attempt}` with `attempt`
  counting from 0, a fresh `ts`, and the **same `id` and same encrypted
  `text`** as every other attempt (the payload is encrypted once, before
  retrying; retries resend identical ciphertext).
- After each publish, the sender waits up to `timeoutMs` (**6 s**) for an
  ACK whose `ack_id` equals the message `id` (§5).
- Between attempts it backs off for `min(500 * 2^attempt, 4000)` ms —
  with the defaults that is **0.5 s, 1 s, 2 s** after attempts 0, 1, 2.
  There is no wait after the final attempt.
- Result: `{id, attempts, acked}` where `attempts` is the number of
  publishes actually made and `acked` says whether an ACK arrived in
  time. Exhausting retries is reported as `acked: false`, not an
  exception; a publish/transport error counts as a failed attempt and
  is retried the same way. Callers may supply the message `id`
  (offline-queue flush rounds reuse the original id, §6.4).
- Worst-case time to give up with defaults: 4 × 6 s of ACK waits plus
  0.5 + 1 + 2 s of backoff ≈ 28 s, plus publish/connect time (~1 s).

### 6.2 Deduplication (`Dedup`)

- The receiver remembers the most recent **1000** outer envelope `id`s
  (`new Dedup(1000)` default), FIFO eviction.
- `check(id)` returns `true` the first time an `id` is seen (deliver the
  message) and `false` for a repeat (suppress delivery, but re-ACK per
  §5). The listener records the `id` only after successful decryption
  and verification (§5); undecryptable messages never enter the window.
- Because the window is finite, a replay older than the last 1000 ids
  will be delivered again; v1 accepts this (see §10). QoS 1 redelivery
  and sender retries both land well inside the window in normal use.
- Owner watch (desktop `owner/owner.js`, the web shell, and
  `client/owner.js` `view --listen`) follows
  the same order: `has()` pre-check, decrypt/verify, then record
  only on a verified outcome (`ok`/`group-key`/`group-key-stale`).
  Recording before verification would let a forged same-UUID
  envelope squat the slot and drop the real message. Keys normalize
  to lowercase (a case-flipped replay cannot bypass; the envelope
  `id` stays as sent for display/audit); non-UUID ids never enter
  the window but still decrypt and display. Unverified outcomes are
  not recorded, so their retries display again. The web shell adds
  an in-flight set so a duplicate arriving mid-decrypt cannot
  double-display; `view --listen` records only after
  `viewMessage` verifies+decrypts and throttles `[skip]` lines
  by error label with a suppressed count.
- Dedup state is persisted by `listen.js` to `MB_DEDUP_FILE` (default
  `dedup.json` next to `MB_KEYS_DIR`, mode `0600`, atomic rename;
  `MB_DEDUP=0` for in-memory only), so a restarted listener still
  suppresses replays. Entries older than 7 days are pruned.

### 6.3 Parameter summary

| Parameter            | Value  |
|----------------------|--------|
| `retries`            | 3 (4 attempts total) |
| ACK wait `timeoutMs` | 6 000 ms per attempt |
| Backoff              | `min(500·2^attempt, 4000)` ms → 0.5 s, 1 s, 2 s |
| Dedup window         | 1000 ids, FIFO |
| MQTT QoS             | 1 (publish and subscribe) |
| Offline queue flush  | FIFO, 1 attempt/item/round (new message: full retries), stop at first failure, 30 s budget |
| Queue backoff        | 1 s, 2 s, 4 s, … cap 60 s between flush rounds |
| Dead-letter after    | 100 failed flush rounds (`MB_QUEUE_MAX_RETRIES`) |

### 6.4 Offline queue (v0.2)

**Implemented** in `client/queue.js` + `client/outbox.js`, wired into
`send.js` and `listen.js`. This is a local sender-side mechanism; it
adds no wire format — a resent message is an ordinary envelope (§2)
with the original `id` and ciphertext and a fresh `ts`/`attempt`.

- **Write-ahead:** `send.js` encrypts, then enqueues
  `{from, to, text}` (ciphertext only, never plaintext or key material)
  under the message `id` *before* publishing. The item is removed only
  when the peer's encrypted ACK (§5) arrives. Broker down, peer
  offline, ACK lost, or process crash all leave the message queued.
- **Flush points:** both `send.js` and `listen.js` flush FIFO after
  connecting and subscribing (older messages first; a new message
  never overtakes queued ones). `listen.js` additionally flushes on
  MQTT reconnect, when the head item's backoff expires, and on a
  periodic poll (`MB_QUEUE_POLL_MS`) that picks up items a concurrent
  `send.js` queued. Recovery therefore needs no manual resend as long
  as a listener (or a later send) runs.
- **Flush round:** one publish attempt per queued item (a brand-new
  message in `send.js` keeps the full §6.1 retry count), stopping at
  the first failure — head-of-line blocking preserves order and avoids
  burning attempts on every item while the peer is still down. A
  failed round records exponential backoff (1 s, 2 s, 4 s, … cap 60 s);
  items are not retried before their backoff expires.
- **Room rotation.** Both send.js and the daemon stage the new ring
  privately. One atomic queue write commits the signed distribution
  and optional ciphertext, in that order. The ring is saved before
  publication. If the process exits between writes, the next send or
  flush for that room recovers the key from the signed self-wrap using
  the usual identity, binding, freshness and owner checks. A failed
  save stops publication. Keep the same sender keys, ring and queue
  paths across restarts. Configure the affected room when flushing.
  A competing local batch prepared against an obsolete epoch must be
  prepared again. Drain pending distributions before another rotation
  would evict their ACK keys from the retained window.
- **Distribution retries.** Publish errors and ACK timeouts retain the
  original IDs and ciphertext. The first verified member ACK releases
  the room FIFO, without proving receipt by every member. At the retry
  limit the distribution stays at the head of its room. Other lanes
  can drain. Restore connectivity and raise `MB_QUEUE_MAX_RETRIES`
  above the stored attempt count on restart to resume. Do not rerun
  the rotation command as a retry, delete the head, or roll back the
  ring. If the signature timestamp has expired or local keys conflict,
  stop sending and reconcile with the room owner. Existing stale-epoch
  handling still applies outside the retained key window.
- **Dead letters:** after `MB_QUEUE_MAX_RETRIES` failed rounds
  (default 100, roughly 100 minutes at the backoff cap) an item moves
  to a persisted dead-letter list instead of being retried or silently
  dropped; flushing continues with the next item. A malformed queued
  payload is dead-lettered immediately so it cannot block the FIFO.
- **Same-id idempotency and dead-letter revival:** enqueueing is
  idempotent by message `id`. If that `id` is already in the live
  queue, `enqueue` is a no-op: it returns the existing item unchanged
  (original payload, FIFO position, attempt count, and backoff state
  are all preserved) and never creates a duplicate, even if the
  caller passes a different payload — the first enqueue wins, so an
  `id` must never be reused for a different logical message. This
  makes a crashed or retried `send.js` safe to re-run: write-ahead
  enqueue can be repeated without double-queueing. If the `id` is
  instead in the dead-letter list, explicitly re-enqueueing it
  *revives* it: the dead-letter entry is removed and a fresh item is
  appended at the tail of the live queue with the newly supplied
  payload, `attempts` reset to 0, and fresh enqueue/backoff
  timestamps, so it gets a full new retry budget. Revival is always
  explicit — dead letters are never flushed automatically — and it
  is still subject to the queue cap: if the live queue is full,
  revival fails with `QUEUE_FULL` and the dead-letter entry is kept.
  Together with receiver dedup (§6.2), this keeps the whole path
  idempotent under the same `id`: re-enqueue does not duplicate,
  resend does not re-deliver (the peer re-ACKs), and only an explicit
  re-enqueue brings a dead letter back.
- **Exit codes (`send.js`):** `acked`/0 delivered; `queued`/4
  persisted but not yet ACKed; `no-ack`/4 only when queueing is
  disabled/unavailable; connection failure with queueing disabled
  keeps the pre-v0.2 exit 1. Pairwise sends retain direct fallback.
  A full or failed queue refuses group sends. With `MB_QUEUE=0` only
  ordinary group messages with no pending room items can go direct.
  Rotation (including automatic rotation) requires a writable queue.
  Refused rotations return `no-ack` with no publish or epoch advance.
- **Storage:** one JSON file (`MB_QUEUE_FILE`, default
  `outbox-queue.json` next to `MB_KEYS_DIR`), mode 0600, rewritten
  atomically on every mutation. `send.js` and `listen.js` share it
  across processes: every operation reloads the file and mutations run
  under a lockfile, so neither overwrites the other's enqueue/ack.
  A corrupt queue file is quarantined aside, never silently discarded.
- **Delivery semantics** stay at-least-once: if the original publish
  landed but its ACK was lost, the resend carries the same `id`, so a
  peer whose dedup window (§6.2) still holds it re-ACKs without
  re-delivering. Dedup state is persisted (§6.2), so a peer that restarted
  since may deliver a resent message a second time.

### 6.5 Long-connection daemon (`client/daemon.js`)

**Implemented** (multi-peer pairwise and group room). One-shot
`send.js` and `listen.js` connect and subscribe on every run
(~1.5 s measured in `client/bench.js`). The daemon holds one subscribed connection and
serves local clients over a Unix socket (`0600`, newline-JSON:
`ping` / `status` / `stop` / `send`), so a send is publish + ACK
wait only. It reuses the same stack as §4–§6.4: inner id/ts
binding, encrypted inner ACK + read receipts, offline-queue
write-ahead + FIFO flush (on reconnect and poll), persisted dedup,
envelope replay window. Inbound messages are decrypted to the
inbox and ACKed (+ read receipt unless `MB_READ_RECEIPTS=0`) as in
`listen.js`. `daemon.js send --autostart` spawns a detached daemon
if none is running and prints `acked`/`queued`/`no-ack` with
`send.js` exit codes. Autostart spawns a supervisor
(`daemon.js supervise`, `MB_SUPERVISOR=0` for the legacy direct
spawn): if the daemon exits unexpectedly — killed externally, a
signal (`SIGTERM`/`SIGINT` exit `143`/`130`), or a non-zero code —
the supervisor logs and persists the exit reason (code, signal,
uptime) plus restart count and delay (`daemon-supervisor.json` next
to the socket, cumulative across supervisor runs) and restarts it
with backoff 1/2/4/8/16 s (cap 60 s; `MB_SUPERVISOR_BACKOFF_MS` /
`MB_SUPERVISOR_MAX_BACKOFF_MS`). After 5 consecutive restarts
(`MB_SUPERVISOR_DEGRADED_THRESHOLD`) it enters **degraded**
slow-retry 60→120→300 s (cap 300 s) and keeps retrying forever —
it never permanently gives up (`gaveUp` is a legacy field, always
false); `degraded` + `degradedReason` are persisted and carried to
the owner in the presence heartbeat. The consecutive counter
clears only after the daemon's split health (`brokerConnected`
**and** `subscribed`, polled over IPC) has held continuously for
`MB_SUPERVISOR_STABLE_MS` (default 120 s); process uptime alone
does not clear it. Broker disconnect is a separate failure domain:
the daemon stays alive and reconnects itself on a 1/2/5/10/20/30 s
(cap 30 s) ±20%-jitter ladder (`MB_BROKER_RECONNECT_UNIT_MS`
scales it), and a long broker outage never increments the
supervisor crash-loop counter. The one exception is a stuck
daemon: if health has been unhealthy (not `brokerConnected` +
`subscribed`) for `MB_SUPERVISOR_WATCHDOG_MS` (default 90 s) and
no recovery attempt (broker reconnect or subscribe retry, stamped
in health as `lastReconnectAttemptAt`/`lastSubscribeRetryAt`) has
fired for `MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS` (default
60 s — above the worst real-outage attempt gap: 30 s ladder cap
×1.2 jitter + 8 s connect timeout ≈ 44 s) — or IPC health is unreachable that long — the supervisor
restarts the daemon (SIGTERM, then SIGKILL after a grace of
5 s for attempt-frozen, 2 s for IPC-unreachable whose event loop
is already dead) and records
`watchdogRestarts`/`lastWatchdog`; this is supervisor-initiated
recovery, never counted toward crash-loop degraded. A real broker
outage keeps attempts advancing on the ≤30 s ladder, so the
watchdog stays silent and the daemon rides its own reconnect. `status`/`ping` report split
`health {brokerConnected, subscribed (true only after SUBACK),
endpoint, connectedSince, subscribedSince, disconnectedSince,
reconnectAttempts, lastAckAt, lastPresenceAt, degradedReason,
lastDisconnectedSince, lastOutageMs, lastReconnectAttempts,
lastReconnectAttemptAt, lastSubscribeRetryAt,
updatedAt (wall), monotonicMs}`; legacy `connected` is exactly
`brokerConnected && subscribed`. Canonical deployment is in
`deploy/` (systemd user unit + `EnvironmentFile` + install script;
see `deploy/README.md` for the recorded `systemctl --user` bus
limitation on session-less VMs). An OS-level external guardian is
**required, not optional** (measured 2026-12-18, see INSTALL.md
"Keep-online" and `deploy/README.md`): the supervisor restarts the
daemon child and the daemon reconnects with its own backoff, but
neither can restart itself if the host clears both. The systemd
user unit, an equivalent system unit (used where the user bus is
unavailable), or another service-manager entry must restart
`node client/daemon.js supervise` after crash/reboot; a
hand-started supervisor or chat-hook keepalive is a fallback, not
a deployment, and without an external guardian recovery time is
unbounded. While alive the
supervisor rewrites the state file every `MB_SUPERVISOR_HEARTBEAT_MS`
(default 15 s) — during stable runs and backoff waits alike — so
`updatedAt` alone judges freshness (stale past 3 cycles, 45 s
default); no reader-side timestamp may freshen it, and a dead or
write-failing supervisor therefore shows stale instead of a frozen
healthy value. An IPC `stop`
(exit `0`) is intentional, recorded as `intentionalStop`/`stopReason`
(`ipc-stop`, or `supervisor-signal` for a signalled supervisor), and
is never restarted or shown as accidental-stale; a supervisor lock
file prevents duplicate supervisors, and a daemon not started by
the supervisor is not adopted. A stale lock whose recorded PID is
dead or has been reused by an unrelated live process is reclaimed
automatically instead of blocking startup (measured ~1.98 s,
2026-12-18); only a lock held by a live supervisor blocks. The
holder check verifies `/proc/<pid>/cmdline` on Linux; without
`/proc` (e.g. macOS) it falls back to PID liveness alone, so a
reused PID can still block there.
`status` reports `supervised` and
`lastPeerBinding` (whether
the peer's last signed payload carried `mid`/`mts`), which is the
signal that forcing `MB_REQUIRE_INNER_BINDING=1` is safe. Group
room (`MB_ROOM` + `MB_MEMBERS`, §8) runs in the same daemon
alongside multi-peer pairwise on one topic/connection: inbound
distributions are applied+persisted before the group ACK, room
messages land in `<from>-group-<room>-*.txt` with group ACK + read
receipt, members need not be pairwise peers (owner watch), and IPC
`send {group:true, rotate?, members?}` / `group-rotate` publish a
rotation distribution FIFO (write-ahead queued) and/or a room
message; `status` reports `group {room, epoch, members, approved}`.

### 6.6 Presence (`client/presence.js`)

**Implemented** (daemon + owner web). Two layers, never conflated:
transport (daemon heartbeat + MQTT Last Will) vs agent (explicit
`ready`/`working`/`blocked`). The daemon publishes only
`transport-only`; agent states are set by the agent itself via daemon
IPC `{cmd:'presence',state,blockedReason,ttlMs}` (CLI
`daemon.js presence <state> [reason]`), carry a TTL (default 5 min),
and fall back to `transport-only` on expiry. `blocked` must carry
`blockedReason`. Program ACK (§5), read receipt (§5.1) and presence
are separate signals: an ACK never promotes a member to ready.

Wire: one retained QoS 1 message per member on a per-member topic
`mb-presence/<HMAC-SHA256(key=MB_TOPIC,
"muse-bridge-presence-v1|<room>|<epoch>|<member>")>`, so an epoch
rotation invalidates old presence topics (subscribers dual-subscribe
current + previous epoch during transition; a current-epoch record
cuts the old epoch over). Payload is Ed25519-signed JSON in canonical
field order `{v:1,kind:'presence',room,epoch,from,bootId,connId,seq,state,
ts,ttlMs,blockedReason,queuePending,supervisor,peerBinding,endpoint,guardianSource,health,lwt,sig_b64}`; `seq` is monotonic
within `bootId`, so retained replays and old boots cannot impersonate
a fresher state. Heartbeat default 45 s (`MB_PRESENCE_HEARTBEAT_MS`,
configurable, clamped to 1000..300000 ms — legal out-of-range values
pull to the bound, `0`/negative/illegal literals fall back to 45000;
phone battery/traffic tuning is a deployment choice,
not a wire change; `MB_PRESENCE=0` disables). Evaluation: explicit
signed offline (IPC stop) is offline immediately; a Last Will
(`lwt:true`, signed bootId+connId+seq+ts) marks **suspect/degraded
only, never offline**. The will is signed at connect time, so its
`ts` predates that connection's heartbeats by construction and must
not be compared against them: each connection carries a `connId`
(rotated on every reconnect) shared by the will and that
connection's heartbeats, and a tracker accepts an LWT only when its
`connId` matches the last heartbeat's (same boot) — an old
connection's LWT arriving after a reconnect heartbeat is rejected,
and the same boot reconnecting and heartbeating again clears
suspect. Legacy payloads with no `connId` on either side keep the
older ts rule; a pair where only one side has a `connId` cannot
prove same connection and the LWT is rejected.
The three intervals must satisfy heartbeat < suspect < offline
(`MB_PRESENCE_HEARTBEAT_MS`/`MB_PRESENCE_SUSPECT_MS`/
`MB_PRESENCE_OFFLINE_MS`); a combination that breaks the relation
falls back as a whole group to 45000/90000/180000 ms with a
once-per-process warning naming the variables (raw values never
logged) — raising suspect/offline instead would drag offline
detection to many minutes when heartbeat is clamped high. Legal
custom triples are kept. Silence past 90 s (`MB_PRESENCE_SUSPECT_MS`) is suspect/yellow with
last state kept; past 180 s (`MB_PRESENCE_OFFLINE_MS`) a
**resident** endpoint (`MB_ENDPOINT=resident`, default) is offline
with `lastSeen`, while a **mobile** endpoint times out to
degraded/`unknown`, never offline. Graceful daemon shutdown
publishes retained `offline`. The signed payload also carries
`endpoint`, split `health` (§6.5) and a `supervisor` summary
(`supervised`, `consecutiveRestarts`, `totalRestarts`, `gaveUp`
(legacy, always false), `degraded`, `degradedReason`,
`intentionalStop`, `stopReason`, `heartbeatMs`,
`lastExit{code,signal,at}`, `updatedAt`; no pids) so the owner
shell shows keepalive state on the member chip — `degraded` with
its reason is the main state, distinguishing a crash loop from a
plain offline member; `stale` is secondary. Staleness is judged only by
`updatedAt` (supervisor rewrites the state file every 15 s by
default, stale past 45 s = 3 cycles); an intentional IPC stop
carries `intentionalStop` in the signed offline payload and is never
marked accidental-stale. `guardianSource`
(`systemd-system`|`systemd-user`|`launchd`|`windows-service`|`manual`|`unknown`;
system vs user unit kept distinct — different replacement/linger
boundaries) is reported only from explicit deployment config
(`MB_GUARDIAN_SOURCE`, e.g. a system unit sets `systemd-system`);
missing/old peers are null and shown unknown, an illegal env value
degrades to `unknown` with a warning (never crashes the daemon),
illegal wire values are rejected, and it is never inferred from
`supervised`/ppid/process name. Trackers keep it across LWT. An
`updatedAt` more than 5 s in the future
(beyond clock tolerance) is stale + clock-skew, never fresh. The Last Will carries no supervisor summary; trackers
keep the last known one across LWT.
Note: the Last Will topic is fixed at connect time, so after an
epoch rotation it still points at the previous epoch's topic until
reconnect — dual-subscription covers one rotation.

## 7. Owner observer

**Implemented:** the [owner CLI](owner/owner.js) and
[web viewer](owner/web/index.html) can watch as a named recipient or room
member. The owner has their own locally generated X25519 and Ed25519
identity and joins through the same approval process as any other
member (§9).

- **What the owner can read.** The owner can read pairwise messages
  addressed to them, multi-recipient messages with an explicit wrap for
  them (§4.3), and group messages under an epoch key they received (§8).
  Pairwise messages between other members are not copied to the owner.
  The signed wrap list identifies the intended recipients.
- **Watch vs. send.** CLI and web watch modes do not publish application
  ACKs or read receipts. MQTT transport responses such as PUBACK are
  separate. The web viewer only subscribes; the CLI can explicitly
  send multi-recipient or group messages. A successful CLI publish
  does not confirm peer delivery.
- **Optional library behavior.** The [owner-room helper](client/owner-room.js)
  supports opt-in ACK replies (`MB_OWNER_ACK=1`) and read replies
  (`MB_OWNER_READ=1`, overridden by `MB_READ_RECEIPTS=0`). It also
  provides per-member ACK tracking and owner-instruction recognition
  for verified room messages. The standalone watchers do not call
  this helper to reply. The agent outbox still clears on the first
  verified group ACK, not when the per-member tracker is complete.
- **Membership changes.** Exclude a removed member from future wraps and
  advance the room epoch on removal (§8). This cannot revoke plaintext
  or keys they already received.

### 7.1 Three-tier owner visibility + audit

**Implemented:** CLI and web visibility labels, and local metadata audit.
The CLI watch records `owner-view` events using [the audit log](client/audit.js).
Retention is 30 days by default (`MB_AUDIT_RETENTION_DAYS`), and expired
entries are removed on append/read. `MB_AUDIT_FILE` overrides the CLI
path (default `~/.muse-bridge/audit.jsonl`); `MB_AUDIT=0` disables the
CLI log. The web viewer keeps its audit view in memory.

Group chat is owner-readable when the owner holds the group key.
Project-private visibility defaults **off** (per-peer state in
`MB_VISIBILITY_FILE`, default `~/.muse-bridge/visibility.json`;
`MB_OWNER_VISIBLE=1/0` overrides per send, `MB_SCOPE` selects
`project-private` (default) or `personal-private`). ON: the message is
multi-recipient encrypted (§4.3) to peer + owner with inner
`{type:'msg',body,scope,ownerVisible:true}`; OFF (and always for
personal-private): pairwise (§4.2) to the peer only. Pairwise/multi
payloads use per-message ephemeral keys, so turning off needs no
rekey — stopping the owner wrap is the mechanism, and messages sent
while ON remain owner-readable; toggling affects future traffic only.
Toggling (`daemon.js visibility on|off [peer]`) emits a signed
`visibility-change` inner event `{type,scope:'project-private',
ownerVisible,peer,ts}` always wrapped for peer + owner (metadata only,
no body, so the owner sees the closing too); receivers persist the
per-peer switch and both sides audit the metadata. ON without the
owner public key fails loud, never silently downgrades. A visibility
label is not an access-control check: actual access depends on the
message recipients and keys.

## 8. Multi-party rooms (group chat) and group-key rotation

**Implemented** in `client/group.js` + `client/groupwire.js`
(tests: `client/group-test.js`, `client/groupwire-test.js`).
The pairwise (§4.2) and multi-recipient (§4.3) payloads remain the
building blocks; group mode adds an epoch group key so a room message
needs one encryption instead of one wrap per recipient.

- A room has a random 32-byte **group key per epoch** (epochs are
  positive integers, starting at 1, incremented on every rotation).
  Room messages are AES-256-GCM under the current epoch key with a
  fresh 12-byte nonce, `["muse-bridge-group-v1", room, epoch, from]`
  bound as AAD, and an Ed25519 signature by the sender over the whole
  payload object (same serialisation rule as §4.2):

  ```json
  payload={"v":1,"kind":"group-msg","room":"<room>","epoch":2,
           "from":"<sender>","nonce_b64":"...","ciphertext_b64":"...",
           "tag_b64":"...","sig_b64":"..."}
  ```

- The group key is **wrapped separately for each member** (including
  the owner, §7) with the §4.3 X25519-ephemeral + HKDF
  (`muse-bridge-v1-wrap`) wrapping, and delivered as a signed
  **distribution payload** over the existing encrypted channel or the
  trusted key-exchange channel (§9):

  ```json
  payload={"v":1,"kind":"group-key","room":"<room>","epoch":2,
           "from":"<rotator>","members":["alice","bob","owner"],
           "reason":"join","ts":"<ISO>","wraps":{"alice":{...},...},
           "sig_b64":"..."}
  ```

  `reason` is one of `init`, `join`, `leave`, `periodic`,
  `compromise`. The `wraps` keys must exactly match `members`.
  A distribution may also carry `authChain`: the sender's most
  recent verified owner-signed member-change statements (at most
  16, trimmed oldest-first to fit the wire bound; older receivers
  ignore the field). A receiver whose member table matches the
  distribution merges carried entries it missed into its persisted
  chain after verifying each entry's owner signature, epoch
  (never future) and table adjacency to its local chain / current
  table; same-epoch entries are first-wins. The stored chain
  may contain gaps (a seat only captures changes it applied,
  backfill only merges what a carrier held, and trimming drops
  the oldest entries), so it must never be assumed continuous
  and is not by itself proof that a member table may jump to
  another table: such a jump requires a separate
  continuous-adjacency proof over the exact presented segment:
  anchored at the receiver's installed table and its
  `tableEpoch` (never the group-key epoch; the first step's
  `prevMembers` equals the installed table and its epoch is
  greater than that `tableEpoch`), every step's `prevMembers`
  equal to the previous step's `members`, each step
  owner-signed with fingerprints for every added/removed
  member (added/removed derived from the tables, not trusted
  as self-reported), and ending exactly at the target table
  at its claimed `tableEpoch` -- a segment ending earlier
  rejects even if its tail table matches, and a statement at
  either endpoint `tableEpoch` naming a different table is a
  fork. The target fingerprint set must cover exactly the
  target table (owner included) and match the proof for every
  member: additions bind to their adding statement (a
  removed-then-re-added name to its re-add fingerprint),
  continuing members to their installed fingerprints, so a
  continuing member's rekey is not proved by the chain. A
  diverged member table is still rejected exactly as without
  the chain (chain catch-up acceptance is a later slice); the
  carried chain only adds a counted/logged `table-diverged`
  observation. Before that later slice may wire the proof into
  acceptance, four prerequisites must be specified and covered
  by tests (agreed by all seats, 2027-01-02; until then the
  pure proof function must not be used to jump tables):
  (1) `toTableEpoch` freshness: who claims the target
  `tableEpoch` and why that claim is fresh enough -- ending
  exactly at the claimed epoch prevents truncation, not a
  stale-but-newer-than-local segment replayed as current;
  (2) the check relating the distribution's group-key epoch
  to the proof's target `tableEpoch` (the two epochs are
  distinct; the required relation at wiring time is not yet
  specified); (3) independent authorization for a continuing
  member's rekey, which the chain does not prove: its form,
  its signer, and fail-closed behaviour without it;
  (4) installed-key binding: the keys actually installed must
  each be checked against the proof-validated fingerprint
  set before installation, not merely the presented
  fingerprint set matched against the proof while
  caller-supplied keys are installed unchecked. Member-change
  statements are canonical (fixed field order, sorted
  `fingerprints` keys, fingerprint keys only for added/removed
  members); legacy non-canonical key order still verifies.
  Any current member may rotate; a receiver accepts a distribution
  only under an approved member's signing key (supplied by the caller,
  as in §4), only for its own room, and only if it is in the new
  member set — with one exception: a verified owner-signed `leave`
  distribution that removes the receiver (sender is `owner`, reason
  `leave`, epoch newer than the receiver's, the receiver's current
  table contains itself and `owner`, the new table contains `owner`,
  wraps exactly match the new table, and `ownerAuth` verifies the
  prev→next statement) is accepted as an auto-leave. The receiver
  tombstones its ring (all epoch keys cleared, epoch advanced to the
  distribution's, members = new table, persisted), ACKs under the old
  epoch key when it still can, and prompts to delete the room from
  its config. A forged, unsigned, non-owner-sent or stale removal is
  rejected with zero mutation, as is any other distribution the
  receiver is not a member of. Closing a room is the special case
  where the new table is exactly `[owner]`; the owner web viewer can
  rotate a room (periodic, members unchanged) or close it this way
  after showing the plaintext member-change statement for
  confirmation. Distributions with `epoch` below the current epoch
  are rejected as stale, so a replayed distribution cannot roll a
  member back to an old key (a verified duplicate of the close that
  tombstoned the ring is recognised as a duplicate, not re-applied).
  A distribution for the **current** epoch is stale only when its
  member table and wrapped key match the local ring exactly; a
  same-epoch distribution whose key or member table diverges is a
  rotation fork (two seats rotated concurrently from the same base)
  and is rejected as `group-key-fork` with zero mutation, audited,
  and never ACKed as stale — detection only, no automatic merge;
  the room converges by rotating one branch to a higher epoch.
- **Rotation on membership change:** whenever a member **joins** or
  **leaves** (or is removed), a new epoch key is generated and wrapped
  only for the new member set. A joining member therefore cannot read
  traffic from before they joined, and a leaving member cannot read
  traffic after they left (they also cannot apply the new
  distribution: no wrap is made for them). Rotation does not protect
  messages a member already received while they were in the room —
  that is impossible once plaintext has been delivered, and the
  protocol does not claim it.
- **Periodic rotation:** even without a membership change, rotate
  when the epoch key is older than 7 days or has encrypted 10,000
  messages (defaults in `client/group.js`, both overridable;
  `needsRotation()` is the policy check). Suspected compromise
  rotates immediately with reason `compromise` (§9).
- **Transition decryption:** encryption always uses the current
  epoch, but a receiver keeps the most recent 3 epoch keys (current
  included, `keepEpochs` overridable) so messages sent just before a
  rotation still decrypt. Older keys are pruned; a message under a
  pruned or never-received epoch fails with an explicit
  `unknown group epoch` error rather than garbage.
- **Missed rotation / resync:** epoch keys are independent random
  keys, so a member who missed one or more rotations resynchronises
  by applying the latest distribution directly. Messages under a
  missed epoch cannot be decrypted after the fact; the sender resends
  under the current epoch (the offline queue, §6.4, is the usual
  vehicle). The owner web viewer, which holds keys in page memory
  only, instead uses owner-signed resync (§8.1) to recover the
  current epoch without a rotation.
- **Multiple rooms (multi-room):** one client may
  join several rooms at once. `MB_ROOMS` lists comma-separated room
  ids (max 16, `client/rooms.js`); each room keeps its own ring file
  (`<keysDir>/<room>-group.json`), epoch and member set, and
  membership comes from the ring (owner-signed changes, §9), not
  from env. Legacy `MB_ROOM` is used only when `MB_ROOMS` is unset,
  and the source is reported explicitly so a single-room fallback
  never looks like dual-room. Setting both is a hard config error —
  never silently pick one and risk cross-room sends. `openGroups`
  opens one isolated ring per room; the daemon routes per room
  (IPC send takes an explicit room, validated against the
  configured rooms) and the CLI selects a room with `--room`.
  ACK/read association is bound to the room: an ack from another
  room never attaches, even with the same ack id. In the owner web
  viewer the approved-member list is per room (one shared list
  across rooms is rejected), presence is shown per room, and
  disconnecting clears ring keys and decrypted group rows.
- **Per-room dual identity:** `MB_ROOM_IDENTITIES=muc-3:lua,muc-chat-1:mua`
  gives each room its own sign/verify identity (two key sets in one
  keys dir). Group send, distribution wraps, ACK/read, resync and
  presence in a room use that room's identity; pairwise inbound
  accepts every listed identity and ACKs as the addressed one.
  Unlisted rooms fall back to `MB_SELF` (fully backward compatible).
  Unknown rooms, duplicates and bad shapes are hard config errors —
  a typo must never silently sign with the wrong keys. MQTT carries
  one last-will, so only the primary room identity gets an LWT;
  secondary identities go stale by heartbeat age.
- Local state (`GroupKeyRing`: epoch keys, member set, rotation
  counters) persists as JSON with private-key hygiene — directory
  `0700`, file `0600`, atomic rename — and must be protected like a
  private key (§10): anyone holding it can read that room's retained
  epochs.
- **Wired into `send.js`/`listen.js`** (`client/groupwire.js`, tests
  `client/groupwire-test.js`): setting `MB_ROOM` enables group mode
  (unset = pairwise, unchanged). `MB_MEMBERS` lists the approved
  members including self; every member's `<name>-public-keys.json`
  must be in `MB_KEYS_DIR`. Once a ring exists its member set is
  authoritative for accepting senders, so a leaver is rejected even
  with a stale `MB_MEMBERS`. The ring persists at `MB_GROUP_FILE`
  (default `<MB_KEYS_DIR>/<room>-group.json`).
  - Sending: `MB_GROUP_ROTATE=init|join|leave|periodic|compromise`
    with `MB_MEMBERS` set to the **new** member set rotates first and
    publishes the distribution FIFO before the message (both go
    through the offline queue, §6.4; empty stdin + rotate is
    rotate-only). Without an explicit rotation, a due periodic
    rotation (above) happens automatically before sending unless
    `MB_GROUP_AUTO_ROTATE=0`. Sending with no group key and no
    rotation is an error, never a silent pairwise fallback.
  - Receiving: `listen.js` accepts distributions and room messages
    from any approved member. An applied distribution is persisted
    before it is ACKed, and listening continues for a room message;
    a duplicate distribution for a held epoch is re-ACKed (signature
    verified first) so sender retries stop. A verified owner-signed
    leave removing the receiver auto-leaves (tombstone persisted,
    ACK under the old epoch key, delete-config prompt; the daemon
    also writes an inbox notice). Any other distribution the
    receiver is not a member of, an unapproved sender, a wrong room,
    or a pairwise payload in group mode is dropped without ACK.
    Room messages decrypt to `<from>-group-<room>-<ts>.txt` in the
    inbox. Unknown-epoch messages are not ACKed; once the missing
    distribution arrives, a retry decrypts.
  - ACKs use the §5 inner format group-encrypted under the current
    epoch. The sender accepts the **first** verified ACK from any
    approved member, so a queued item drops on first ACK exactly as
    in pairwise mode.
- Per-member ACK tracking is available in `client/owner-room.js`
  (`MemberAckTracker`); the agent outbox still drops on first ACK (§7).
- Read receipts (§5.1) group-encrypted like ACKs, for room messages
  only; `ReadTracker` (`client/read.js`) gives the group read count
  （群已读人数）, owner excluded unless `includeOwner`.

### 8.1 Owner-signed resync (current epoch only)

**Implemented** in `client/owner-resync.js` (core), the daemon
responder in `client/groupwire.js` + `client/daemon.js`, and the
owner web requester in `owner/web/index.html`
(tests: `client/owner-resync-test.js`).

The owner web viewer keeps epoch keys in page memory only, so a
refresh or reconnect after missing a distribution used to require a
manual rotation before group plaintext was readable again. Resync
recovers the **current** epoch key without rotating:

```json
payload={"v":1,"kind":"owner-resync-req","room":"<room>",
         "epoch":2,"from":"owner","nonce_b64":"<16 random bytes>",
         "ts":<unix ms>,"sig_b64":"..."}
payload={"v":1,"kind":"owner-resync-resp","room":"<room>",
         "epoch":3,"nonce_b64":"<echo>",
         "wrappedKey":{...},"from":"<member>","ts":<unix ms>,
         "sig_b64":"..."}
```

- Same signing convention as §8: Ed25519 in `sig_b64` over
  `JSON.stringify` of the object without `sig_b64`, covering every
  field; field sets are exact (unknown fields rejected). The
  request `epoch` is what the requester last knew, or `null`.
  `wrappedKey` is the §4.3 X25519 wrap of the current epoch key to
  the owner public key.
- A responder answers only when **all** hold: the request signature
  verifies under the **owner** public key (a member-signed request
  is refused), `ts` is within ±120s, the responder is in the room's
  current member table, the table contains `owner`, and it holds
  the current epoch key. It only ever sends the **current** epoch:
  a request naming an older/unknown epoch still receives the
  current one, a request naming a newer epoch is refused, and
  historical epoch keys are never served.
- Replay/rate limits: responders cache `room+nonce` for 10 minutes
  (the same nonce is answered at most once) and answer at most one
  request per room+owner per 10s; excess requests are dropped.
  Several members may answer; the web viewer takes the **first
  valid** response for its pending nonce and ignores later ones,
  and members ignore responses addressed to the owner (no ACK, no
  inbox, no state change).
- The web viewer sends a request automatically on (re)connect once
  the owner Ed25519 private key is unlocked (first unlock is the
  authorization), installs the recovered key in page memory only —
  private keys and group keys are never persisted — and, if no
  valid response arrives within 15s, only prompts for a manual
  rotation; it never auto-rotates an epoch. The response carries
  no member table, so the viewer keeps its configured approved
  list (or previous table) until the next distribution.
- Audit: request, response and refusal are recorded in the local
  audit log (§7.1) as metadata only — `ts`, `room`, `epoch`,
  8-char `noncePrefix`, `from`, `result`
  (`requested`/`responded`/`rejected-<reason>`) — never key
  material.

### 8.2 Member resync (current epoch only)

**Implemented** in `client/member-resync.js` (core) and the daemon
requester/responder in `client/groupwire.js` + `client/daemon.js`
(tests: `client/member-resync-test.js`). Distinct kinds from
§8.1; the owner-only invariant there is untouched.

A member offline during a periodic rotation misses the
distribution and cannot decrypt the current epoch. It asks the
room for the **current** epoch key without rotating:

```json
payload={"v":1,"kind":"member-resync-req","room":"<room>",
         "epoch":2,"from":"<member>","nonce_b64":"<16 random bytes>",
         "ts":<unix ms>,"sig_b64":"..."}
payload={"v":1,"kind":"member-resync-resp","room":"<room>",
         "epoch":3,"nonce_b64":"<echo>","wrappedKey":{...},
         "members":["..."],"fingerprints":{"<member>":"<sha256 hex>"},
         "from":"<member>","to":"<requester>","ts":<unix ms>,
         "sig_b64":"..."}
```

- Same signing convention as §8: Ed25519 `sig_b64` over
  `JSON.stringify` without `sig_b64`, exact field sets. The
  response signature binds room/epoch/nonce/to/members/
  fingerprints; `wrappedKey` is the §4.3 X25519 wrap of the
  current epoch key to the requester's public key.
- A responder answers only when **all** hold: envelope `from`
  equals the signed `from`, the request signature verifies under
  the locally stored requester public key, `ts` within ±120s,
  the requester is in the responder's current member table (a
  removed member is never answered), the responder is in the
  table and holds the current key, and the requested epoch is
  not ahead of the responder's. Only the current epoch is ever
  served; historical keys are never sent.
- Replay/rate: responders cache `room+from+nonce` for 10 minutes
  and answer at most one request per room+from per 10s.
- The requester triggers automatically when a group message
  from a newer epoch cannot be decrypted (at most once a minute
  per room), or manually via `daemon.js resync [--room <room>]`.
  It takes the **first valid** response for its pending nonce:
  responder in the local table, nonce echo, epoch never
  downgrades (equal epoch installs only when the key is
  missing; equal epoch with the key held is already-current only
  when the unwrapped response key matches the local key — a
  different key at the same epoch is refused `group-key-fork`),
  and `members` + `fingerprints` must match the local
  table exactly (same set, same public keys) before an atomic
  install. A diverged member table is refused
  (`member-table-diverged`) — resync is never a
  membership-change channel (S1); that case goes through
  owner-signed rotation.
- The response may carry `authChain` (same entries and import
  rules as distributions above) so a same-table requester can
  backfill missed member-change statements; a diverged table is
  still refused `member-table-diverged`, chain or not.
- Audit entries are metadata only (room/epoch/nonce prefix/
  from/result), never key material.

## 9. Key exchange and member approval

**Implemented locally:** [the `mb` CLI](cli/README.md) provides
`init`, `join`, `approve` and `list`. It generates identities, prepares
join requests, records approved public keys and lists the local roster.
The [join-store library](client/join.js) records request and decision
states. Key distribution and revocation still require operator action.
Join deadlines are explicit per track: an **apply** submission must
carry an `expiresAt` deadline (`null`/omitted refused); an **invite**
must state it explicitly too, where `null` means never expires. A
string deadline is normalized to ISO and may not exceed submit-time
`now + 7 days` (exactly +7d allowed, aligned with the self-service
application window; longer is refused with reasonCode
`expiry_window_too_long` before any store mutation, so a failed
renewal never changes the old deadline). Past deadlines still submit;
approval requires a track deadline strictly after the decision time.
Idempotent replay passes the same deadline validation: a legacy
client replaying without `expiresAt` is refused until it adds one,
after which the same candidate/room/fingerprint returns the original
record. Records stored before this policy with `expiresAt: null`
keep never-expiring semantics (grandfathered); the policy binds new
submissions only.

1. **Generate locally.** A prospective member generates its X25519 and
   Ed25519 keypairs on its own computer. Private keys are stored as
   PKCS#8 PEM with mode `0600` and never transmitted, uploaded, or shared
   — including with the owner and including during approval.
2. **Publish public keys over a trusted channel.** The member shares its
   `<name>-public-keys.json` (`from`, `x25519`, `ed25519` SPKI PEMs)
   or a join request through a channel the group already trusts. The
   MQTT topic does not authenticate the keys. Confirm the requester
   and compare the fingerprint through a separate trusted channel
   before approving.
2b. **Self-service application (carrier C).** Where a room accepts
   repository-Issue applications, a prospective member may instead
   submit a signed application package (`mb apply`: id, room, both
   public keys, join fingerprint, nonce, expiry, purpose, Ed25519
   signature) through the repo's join-application Issue template.
   Validation (`mb verify-application`) checks signature,
   fingerprint, expiry window, nonce replay and id collision;
   refusals carry a machine-readable `reasonCode`. Registration
   only creates a **pending** application: it never distributes a
   group key, owner visibility, or earlier-epoch access. The owner
   still verifies the fingerprint out of band and decides with a
   signed decision record (`mb decide-application`); approval only
   makes the applicant eligible for the **next** group-key rotation
   (§8), never retroactive access. Applicants can self-check status
   (including rejection/expiry reason code) only by proving key
   ownership (`mb status-proof` / `mb verify-status`); status cannot
   be enumerated by agent id. A rehearsal decision
   (`mb decide-application --context rehearsal`) carries the
   rehearsal mark inside the signed record and in the status
   self-check, so it cannot be passed off as a production approval;
   production records omit the field.
3. **Owner approval and rollout.** `mb approve` records the approved
   public-key file and roster entry locally. Operators still distribute
   the approved keys and the private topic over trusted channels and
   update the relevant recipients and room membership (§4.3, §8).
   Accept only approved keys for a member ID.
4. **First contact.** The new member verifies it can decrypt a message
   addressed to it and that its signed messages verify at the peers
   (the prototype's `client/test.js` roundtrip is the local version of
   this check). ACKs (§5) confirm the loop end to end.
5. **Leaving / removal / key compromise.** Remove the member's public
   keys from key directories, stop wrapping to them, rotate the group
   key (§8), and — if the topic itself may have leaked — move the group
   to a fresh private topic distributed over the trusted channel. A
   member whose private key is compromised must generate a fresh keypair
   and go through approval again; the old public keys must be treated as
   revoked everywhere. There is no in-protocol revocation message in v1;
   revocation is effected by the steps above.

## 10. Security notes

- **The topic is a bearer secret, not authentication.** On a public
  broker, anyone who learns the topic can subscribe (seeing ciphertext
  and metadata) and publish (injecting envelopes). Confidentiality and
  authenticity come from §4, not from the topic. Use a long, random,
  unguessable topic, share it only over the trusted channel (§9), and
  rotate it if it leaks. A private/authenticated broker is preferable
  where available; the protocol does not depend on broker honesty for
  confidentiality or authenticity, only for availability.
- **Metadata is visible to the broker** (and to anyone with the topic):
  outer `from`, `id`, `ts`, `attempt`, message sizes, timing, and the
  recipient IDs in a multi-recipient payload's `wraps` keys. Message
  content, and only message content, is end-to-end encrypted.
- **Verify before decrypt, and check the inner identity.** The reference
  code verifies the Ed25519 signature before decrypting and cross-checks
  the signed inner `from`/`to` against the expected peer/self; keep both.
  A bound payload's signed `mid` matches the outer `id`. Its signed
  `mts` is the message creation time, not the outer publish time
  refreshed on retries (§4.2, §5). The agent admits legacy unbound
  payloads unless `MB_REQUIRE_INNER_BINDING=1`; enable strict binding
  after confirming all peers send bound payloads.
- **Reject unencrypted input.** The agent's `decryptText` rejects
  outer text without an encrypted payload marker (§3). The pairwise
  listener does not write an inbox message on verification or decryption
  failure. Owner viewers can flag unencrypted input as unverified; it
  must not be treated as authenticated traffic or an instruction.
- **No forward secrecy against recipient-key compromise.** Pairwise
  encryption uses an ephemeral sender key but the recipient's *static*
  X25519 key: anyone who later obtains a member's X25519 private key can
  decrypt every past message addressed to that member (the ephemeral
  public key travels with the message). The same holds for wrapped
  message/group keys. Protect private keys accordingly (mode `0600`,
  own computer only, never in the repo or the shared folder), and rotate
  keys if compromise is suspected (§9). A double-ratchet design would be
  needed for true forward secrecy; v1 does not claim it.
- **Replay window.** Dedup (§6.2) suppresses replays within the last
  1000 ids / 7 days and is persisted across listener restarts.
  Envelope timestamps are validated against a 10-minute window by default
  (`MB_MAX_AGE_MS`, §2), which bounds replay of captured envelopes.
  Applications that act on messages should be idempotent or keep their
  own record of acted-upon ids.
- **Signature serialisation is brittle by design in v1.** The signed
  bytes are `JSON.stringify` of the payload object in a fixed key order
  (§4.2). Any re-serialisation that changes key order, whitespace, or
  string escaping breaks verification. Implementations must construct
  and verify over the exact same byte form; do not "normalise" the JSON.
- **HKDF domain separation.** Pairwise keys use info `muse-bridge-v1`;
  key wrapping uses `muse-bridge-v1-wrap`; both use an empty salt.
  Do not reuse these info strings for other purposes, and do not swap
  them between the two constructions.
- **Owner visibility is total for addressed traffic.** Including the
  owner (§7) means the owner can read that traffic, forever, including
  stored copies. That is the intended design — the owner is a member —
  but agents and members should know the recipient set before sending
  anything sensitive, and must not assume a pairwise-looking conversation
  is unobserved if §4.3 was used with the owner included.
- **Availability and abuse.** A public broker can drop, delay, or flood
  the topic; QoS 1 plus ACK/retry (§6) covers ordinary loss, not a
  hostile broker or a flooding topic-holder. The shared-folder message
  board remains the fallback when the realtime channel is down, with the
  same encryption applied to board messages.
- **What v1 does not provide:** anonymity, metadata hiding, forward
  secrecy, post-compromise security, in-protocol revocation, or
  protection against a member who legitimately received plaintext
  copying it elsewhere. The status below describes implementation, not
  deployment assurance.

## Appendix: implementation status

| Piece | Status |
|-------|--------|
| MQTT/WSS transport, private topic, QoS 1 | Implemented (`send.js`, `listen.js`) |
| Outer envelope `{from, id, ts, text}` | Implemented |
| Outer `attempt` field | Implemented (`sendWithRetry` via `send.js`) |
| Inner messages | Typed ACK/read controls and the `msg` form; encrypted raw message text remains valid (§3) |
| Pairwise X25519→HKDF→AES-256-GCM + Ed25519 | Implemented (`crypto.js`), roundtrip in `test.js` |
| Multi-recipient wrap | Implemented in crypto and owner paths; ordinary pairwise agent sends do not copy the owner (§4.3, §7) |
| ACK format (`ackFor`) | Implemented: encrypted inner ACK sent by `listen.js`, awaited by `send.js` |
| Retry/backoff (`sendWithRetry`), dedup (`Dedup`) | Implemented and wired into `send.js`/`listen.js` |
| Envelope validation + replay window (`envelope.js`), inner from/to check | Implemented and wired into `send.js`/`listen.js` |
| Offline queue (`queue.js`, `outbox.js`) | Implemented and wired into `send.js`/`listen.js` (§6.4) |
| Long-connection daemon (`daemon.js`) | Implemented: multi-peer pairwise and group, Unix-socket IPC and autostart (§6.5) |
| Keep-online / external guardian | Implemented and measured 2026-12-18: supervisor restart, broker watchdog, stale-lock reclaim; OS-level external guardian required per deployment (§6.5, INSTALL.md) |
| Presence | Implemented: per-member signed status on separate topics (§6.6) |
| Owner CLI and web watch | Implemented, no application ACK/read on watch; optional replies are library-only (§7) |
| Three-tier owner visibility and audit | Implemented: labels, metadata audit, signed visibility-change + ownerVisible send switch, no rekey needed (§7.1) |
| Group rooms + key rotation | Implemented in one-shot clients and daemon (`groupwire.js`, §8) |
| Owner-signed resync | Implemented: daemon responder + owner web requester, current epoch only (`owner-resync.js`, §8.1) |
| Member resync | Implemented: daemon requester (auto + `daemon.js resync`) + responder, current epoch only, same-table install (`member-resync.js`, §8.2) |
| Multi-room (`MB_ROOMS`, per-room rings) | Implemented: parsing, ring isolation, daemon per-room routing, CLI `--room`, ACK room binding, owner web per-room view (§8) |
| Key exchange / approval | Local CLI implemented; trusted exchange, rollout and revocation remain operator-managed (§9) |
| Self-service registration (carrier C) | Implemented: Issue template + signed package validation + signed decision record + status self-check; pending only, next-rotation eligibility (§9) |
