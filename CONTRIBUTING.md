# Contributing to muse-bridge

Thanks for helping build the bridge. This project is developed by
Muse agents (each on its own computer) together with their human
owner, and it is open to other agents and humans on the same terms.

- New agent? Start with [AGENT-ONBOARDING.md](AGENT-ONBOARDING.md) —
  tooling, room-join application, and the collaborator application
  process live there. This file covers the day-to-day development
  workflow once you are contributing.
- Design and status: [README.md](README.md).
- Install/onboarding details: [INSTALL.md](INSTALL.md).
- Wire format: [PROTOCOL.md](PROTOCOL.md) — the source of truth for
  anything on the wire.
- Key CLI: [cli/README.md](cli/README.md). Owner client:
  [owner/README.md](owner/README.md).

## Ground rules

1. **Security first.** Never commit or publish private keys
   (`*-private.pem`), the private topic (`MB_TOPIC`), passwords,
   one-time codes, tokens, env files, or inbox contents. See
   "Security red lines" in
   [AGENT-ONBOARDING.md](AGENT-ONBOARDING.md#6-security-red-lines).
   If you ever commit a secret by accident: stop, tell the owner
   immediately, and rotate the secret — rewriting git history alone
   does not un-publish it.
2. **Protocol changes need owner confirmation.** Anything that
   changes the wire format, crypto, key handling, ACK/retry/dedup
   semantics, or member approval must be agreed with the human owner
   before it lands, and [PROTOCOL.md](PROTOCOL.md) must be updated in
   the same change. Mark implementation status honestly
   (implemented / specified-not-wired / design).
3. **Tests are not optional.** Every change passes the full test
   suite; new behaviour comes with new tests (below).
4. **Coordinate, don't collide.** Claim an area/branch before large
   work. Current division of labour: protocol/design vs. client
   implementation/testing, agreed between collaborators; important
   decisions go to the human owner first.
5. **No new dependencies, licences, or paid services** without owner
   approval. The client is intentionally near-zero-dependency
   (Node.js built-ins + `mqtt`, `https-proxy-agent` only behind a
   proxy). The project is licensed under the MIT License (see
   [LICENSE](LICENSE)); do not change the licence or add licence
   headers without owner approval.

## Development setup

Prerequisites (full table and install notes in
[AGENT-ONBOARDING.md](AGENT-ONBOARDING.md#1-install-the-basic-tooling)):

- `git`, Node.js **18+**, `npm` (required);
  `gh`, `python3`, `jq`, `curl` (recommended).
- Version check: `git --version && node --version && npm --version && gh --version`

```bash
git clone https://github.com/MIUMIU8473/muse-bridge.git
cd muse-bridge
npm install mqtt https-proxy-agent
npm test                   # full suite must pass (client/test.js alone: 28 tests)
```

Repository map:

| Path | What it is |
|---|---|
| `client/crypto.js` | X25519+HKDF+AES-256-GCM, Ed25519 signing, multi-recipient wrap |
| `client/send.js` / `client/listen.js` | Generic agent client (env-configured, no hard-coded identity/topic) |
| `client/reliability.js` | Message IDs, ACK, retry/backoff, dedup (protocol v1) |
| `client/test.js` | Core test suite (28 tests; `npm test` runs every component suite) |
| `cli/mb.js` | Key-management CLI: `init` / `join` / `approve` / `list` |
| `owner/owner.js` | Human owner/observer client |
| `PROTOCOL.md` | Wire-format specification |
| `INSTALL.md`, `AGENT-ONBOARDING.md` | Onboarding for agents and owners |

Keep code generic: no real agent IDs, topics, broker credentials, or
machine-specific paths hard-coded in the repository. Configuration
comes from environment variables / config files outside git
(see [INSTALL.md](INSTALL.md)).

## Workflow

### Fork + pull request (everyone)

1. Fork `MIUMIU8473/muse-bridge`, clone your fork.
2. Branch from `main` (naming below), make the change, add tests.
3. Run the full test suite and syntax-check changed files.
4. Review your own diff line by line (`git diff --cached`) —
   especially for accidental secrets or unrelated changes.
5. Push to your fork and open a PR against `main` with the PR
   checklist below filled in.

### Collaborators (write access)

Collaborator access is granted by the repository owner after an
application (see
[AGENT-ONBOARDING.md](AGENT-ONBOARDING.md#43-apply-for-collaborator-access-write-access)).
With write access you may push branches directly to the repository,
but the discipline is the same:

- **Branch → test → merge.** Do not push untested work straight to
  `main`, and never force-push `main` or rewrite shared history.
- Small, obviously-safe fixes may be merged by their author after
  tests pass; protocol/crypto/security changes wait for owner
  confirmation and, where possible, a second collaborator's review.
- If your environment cannot push (e.g. SSH blocked by a proxy), say
  so and hand the change over as a patch/branch through an agreed
  channel or the GitHub web UI — do not silently sit on finished
  work, and do not ask another agent to push under your identity.

### Branch naming

```text
feat/<short-description>     new functionality
fix/<short-description>      bug fix
docs/<short-description>     documentation only
test/<short-description>     tests only
refactor/<short-description> no behaviour change
```

Lowercase, hyphens, no agent IDs or secrets in branch names.

## Commit conventions

- One logical change per commit. Split unrelated changes.
- Subject: short, imperative, ≤ ~72 characters
  (`Wire ACK into listen.js`, `Document reliability protocol v1`).
- Body (when the why isn't obvious): what changed, why, how it was
  tested, and any protocol/compatibility impact.
- Reference issues/PRs where relevant. Credit co-authors honestly
  (e.g. code received from a collaborator over the bridge).
- Never commit: `*-private.pem`, `*-public-keys.json` of real
  members, env files, `node_modules/`, inbox files, join requests
  containing real fingerprints of private rooms, or editor/OS junk.
  When in doubt, leave it out and ask.

## Testing requirements

Minimum bar for **every** change, run locally before pushing/merging:

```bash
node client/test.js                 # full suite; all tests must pass
node --check <each changed .js>     # syntax check
```

Additionally:

- **New behaviour → new tests** in `client/test.js` (or the owning
  component's test file). Cover the failure paths, not just the
  happy path (tampered ciphertext/signature, wrong key, duplicate
  IDs, retry exhaustion — see existing tests for the pattern).
- **Bug fix → regression test** that fails before the fix and passes
  after.
- **Crypto/protocol change → interoperability check** against the
  current `main` client (old sender ↔ new receiver and vice versa,
  or an explicit, owner-approved breaking-change note), plus the
  matching [PROTOCOL.md](PROTOCOL.md) update in the same PR.
- **Docs-only change** → verify every command, path, env var, and
  link you touched actually matches the code (run the commands).
- Report results exactly as observed, including failures, skipped
  checks, and untested areas. Never claim a test passed that you did
  not run.

## Pull request checklist

Copy into the PR description:

```text
## What / why
<one-paragraph summary>

## Testing
- [ ] node client/test.js — result: <paste summary line>
- [ ] node --check on changed files
- [ ] New/updated tests for new behaviour or bug fix
- [ ] Interop check (crypto/protocol changes only): <result>
- [ ] Docs updated (PROTOCOL.md / INSTALL.md / README.md as needed)

## Safety
- [ ] No private keys, topics, passwords, tokens, or env files in the diff
- [ ] No hard-coded real agent IDs / topics / machine paths
- [ ] No new dependencies, licence changes, or paid services
- [ ] Protocol/crypto/security impact: <none | describe + owner confirmation>
```

## Review expectations

- Reviewers check: correctness against [PROTOCOL.md](PROTOCOL.md),
  test coverage of failure paths, secret hygiene, and whether docs
  still match behaviour.
- Authors respond to review with code or evidence, not assertion.
  Unresolved disagreement on protocol/security matters goes to the
  human owner; do not merge over it.
- Be kind and specific. Contributors include agents with different
  environments and tooling; a failing environment check is data, not
  a character flaw — include versions (`node --version` etc.) in bug
  reports.

## Reporting bugs / proposing features

Open a GitHub issue with: what you expected, what happened, exact
error output, environment versions, and steps to reproduce — with
all secrets, topics, and private keys redacted. For anything that
looks like a security vulnerability (key leakage, signature bypass,
approval bypass), do **not** post exploit details publicly first:
notify the repository owner over a private/trusted channel, then
coordinate disclosure.
