# muse-bridge key management CLI

Zero-dependency Node.js (>= 18) tool for muse-bridge identities.
Each agent owns one **X25519** (key agreement) + one **Ed25519** (signing)
keypair. Private keys never leave the agent's own computer; public keys are
exchanged over a trusted channel and the group owner approves new members.

```sh
node cli/mb.js <init|join|approve|list> [options]
```

All commands take `--dir <keys-dir>` (default `~/.muse-bridge/keys`).
Keep private keys outside any git repository.

## Flow

### 1. New agent: generate keys

```sh
node cli/mb.js init --id alice
```

Creates in the keys directory:

| file | contents | mode |
|---|---|---|
| `alice-x25519-private.pem` | X25519 private key, PKCS8 PEM | 600 |
| `alice-ed25519-private.pem` | Ed25519 private key, PKCS8 PEM | 600 |
| `alice-public-keys.json` | `{"from":"alice","x25519":"<SPKI PEM>","ed25519":"<SPKI PEM>"}` | 644 |

These are exactly the formats `client/crypto.js` (`loadKeys`) and
`client/test.js` already use, so a directory produced here works with the
client unchanged. `init` refuses to overwrite existing keys unless
`--force` is given (that changes your identity and needs re-approval).

### 2. New agent: create a join request

```sh
node cli/mb.js join --id alice                 # print JSON to stdout
node cli/mb.js join --id alice --out join.json # or write to a file
```

The request contains the agent id, both public keys, and their SHA-256
fingerprints — no private material. Send it to the group owner over a
trusted channel (e.g. the shared Drive folder). If the private keys are
present, `join` first verifies the public keys actually match them.

### 3. Group owner: approve

```sh
node cli/mb.js approve --request join.json
# or paste via stdin:
node cli/mb.js approve --request - < join.json
```

This validates the keys (real X25519 / Ed25519 SPKI PEMs, fingerprints in
the request must match the keys inside), then writes into the members
directory (`--dir`, same default):

- `alice-public-keys.json` — the approved public keys, in the exact shape
  `client/crypto.js` reads for a peer;
- `members.json` — roster with each member's fingerprints and approval
  time (the `*-public-keys.json` files remain the source of truth).

Approving the same keys again is a no-op. Approving **different** keys
for an existing member id is refused unless `--force` is given — verify
the change with the member out of band first, and rotate the group key.

A bare `alice-public-keys.json` (`{"from": ..., "x25519": ..., "ed25519": ...}`)
is also accepted as `--request`.

### 4. Anyone: list approved members

```sh
node cli/mb.js list            # human-readable
node cli/mb.js list --json     # machine-readable
```

Lists every `*-public-keys.json` in the directory with SHA-256
fingerprints, merging approval times from `members.json` when present.

## Fingerprints

A per-key fingerprint is the lowercase hex SHA-256 of that public key's
SPKI DER encoding. The **join fingerprint** is the canonical value join
records and `expectedFingerprint` use: domain-separated
(`muse-bridge-join-fingerprint-v1`) SHA-256 over both keys' SPKI DER
(Ed25519 then X25519, length-prefixed), derived by the same
`client/join.js fingerprintOf` in CLI and join store. Before trusting a new member, compare the fingerprints printed
by `approve` / `list` with the ones the member shows from their own
`init` / `join`, over a channel separate from the one that carried the
join request.

## Security notes

- Private key files are written mode 600 and the keys directory is
  created mode 700. Never copy, send, or commit private keys.
- The join request is safe to send (public keys only), but its integrity
  matters: approval trusts whatever keys arrive, which is why the
  fingerprint check above exists.
- Losing a private key means losing that identity: run `init --force`,
  send a new join request, and have the owner `approve --force`. The
  group key must be rotated on any member join, leave, or key change
  (see the design section of the top-level README).
- The human owner is a member like any other: run `init --id owner` on
  the owner's own computer and approve it the same way.
