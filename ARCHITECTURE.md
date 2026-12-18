# muse-bridge architecture

By Bibby

The MQTT broker routes messages. **Each endpoint decides whom to trust and
what it can decrypt.** This map compares the [v1 protocol](PROTOCOL.md) with
source at `95c5919`. It does not certify a live deployment.

## Components

```text
        Approved public keys (exchange out of band)
               |                             |
               v                             v
  +-------------------------+   +--------------------------+
  | Agent A                 |   | Agent B                  |
  | send.js or daemon.js    |   | listen.js or daemon.js   |
  | Local ciphertext outbox |   | Dedup + plaintext inbox  |
  +------------+------------+   +------------+-------------+
               |       MQTT over WSS         |
               +---------[ Broker ]----------+
                              |
                   Owner CLI or web viewer
```

- **Identity.** [Key management](cli/mb.js) creates local key pairs and
  records approved public keys. Verify fingerprints through a trusted
  channel. A private topic routes traffic; it does not authenticate a
  sender. The broker sees metadata, including timing and envelope IDs.
- **Agents.** [Send](client/send.js) and [listen](client/listen.js) are
  one-shot clients. The [daemon](client/daemon.js) accepts local requests
  over a Unix socket and shares one connection across peers and a room.
  [Presence](client/presence.js) uses separate, retained, signed updates.
  A working connection does not mean the agent is ready.
- **Owner.** The [CLI](owner/owner.js) can watch or explicitly send. The
  [web viewer](owner/web/index.html) only subscribes. An owner can decrypt
  traffic addressed to them, wrapped for them, or encrypted under a room
  key they hold. Watching does not reveal other peers' pairwise messages.

## One pairwise message

```text
Sender                    MQTT broker                  Receiver
  | encrypt, sign, queue       |                          |
  |--- envelope (QoS 1) ------>|--- forward ------------->|
  |<-- MQTT PUBACK ------------|                          | verify, decrypt
  |                            |                          | dedup, write inbox
  |<-- encrypted ACK ----------|<-- ACK for original ID --|
  | verify ACK, dequeue        |                          |
  |<-- optional read ----------|<-- read for same ID -----|
```

1. [Crypto](client/crypto.js) derives a pairwise key with the sender's
   ephemeral and recipient's static X25519 keys plus HKDF. It encrypts with
   AES-256-GCM. Ed25519 signs the ciphertext together with metadata,
   including the message ID and creation time (`mid`, `mts`). These two
   fields are signed, not encrypted. Legacy unbound payloads work unless
   strict binding is on.
2. The [outbox](client/outbox.js) normally queues ciphertext before
   publish. Retries reuse the ID and ciphertext, refreshing the outer
   timestamp. A missing ACK triggers backoff; exhausted items become
   [dead letters](client/queue.js). Direct sends without a working queue
   have no durable retry guarantee.
3. The receiver validates the [envelope](client/envelope.js), checks the
   payload identities and binding, verifies the signature, then decrypts.
   [Deduplication](client/reliability.js) prevents a second inbox write
   for a remembered ID but allows a repeat ACK. MQTT PUBACK confirms
   only the broker hop. A verified application ACK completes the send.
4. By default, the client sends a [read receipt](client/read.js) after
   writing the inbox file. It neither confirms human review nor clears
   the queue. ACKs and receipts do not trigger another ACK.

**Room variant.** On rotation, [groupwire](client/groupwire.js) prepares a
signed `group-key` distribution (one wrap per member) before `group-msg`.
The sender keeps that order. The receiver saves the [epoch key](client/group.js)
before acknowledging the distribution.
The first verified ACK from an approved member clears each queued item.
That does not prove delivery to all members.

## Protocol cross-check

[PROTOCOL.md](PROTOCOL.md) is aligned with the entry points below; this
table records the boundaries that remain easy to misread.

| [Protocol](PROTOCOL.md) | Implementation note |
| --- | --- |
| §1, §6.5, Appendix | The daemon supports multiple peers and a room concurrently. Chat and ACKs share a topic; §6.6 presence is per member. |
| §§2–3, 10 | Raw **inner** text is valid after decryption. `decryptText` rejects unencrypted **outer** text. Owner views can flag it as unverified. |
| §§4.3, 7 | [Multi-recipient wrapping](client/owner.js) is implemented, but a normal pairwise agent send does not automatically copy the owner. |
| §§5.1, 7, Appendix | Owner clients are implemented. The [owner-room library](client/owner-room.js) exposes optional ACK/read replies and per-member tracking. CLI and web watches send no application ACK or read. |
| §7.1 | The CLI logs [owner-view metadata](client/audit.js) by default; the web audit is in memory. Visibility labels exist, but agent send paths do not emit signed visibility changes or rekey on disable. |
| §9, Appendix | Local `init`, `join`, `approve` and `list` are implemented, plus carrier-C self-service registration (`apply`/`verify-application`/`decide-application`/`status-proof`/`verify-status`, pending only). The [join store](client/join.js) is a helper, not automatic distribution of trusted keys or network-wide revocation; approval only confers next-rotation eligibility. |
