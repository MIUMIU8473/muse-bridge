# deploy/ — keep-online guardian deployment

操作顺序与读回判据见 `deploy/RUNBOOK.md`（guardian 接线 +
proxy 刷新环手册）；本文件记原理与实测。

Canonical files:

- `muse-bridge.service` — systemd **user** unit. Runs
  `node client/daemon.js supervise`; the in-daemon supervisor owns
  restart backoff (1/2/4/8/16 s cap 60 s, degraded slow-retry
  60/120/300 s after 5 consecutive restarts, never permanently
  gives up). systemd `Restart=on-failure` only covers the
  supervisor process itself; an IPC `stop` (exit 0) stays stopped.
- `muse-bridge.env.example` — `EnvironmentFile` template
  (`~/.config/muse-bridge/muse-bridge.env`, mode 0600, holds the
  `MB_TOPIC` secret; systemd does not expand `%h` inside env values,
  use absolute paths).
- `install-systemd.sh` — renders the unit for this checkout, seeds
  the env file if absent, `daemon-reload` + `enable --now`.
- `muse-bridge.logrotate` — optional logrotate entry for
  `daemon.log`; not rendered by the installer, replace
  `__MB_STATE_DIR__` by hand to match the unit's `append:` path.
  Installing into `/etc/logrotate.d/` (root-run, log in a
  user-owned directory) requires uncommenting the `su <user>
  <group>` line or logrotate skips it as insecure; a user-level
  timer must not set `su`. Alternative is the daemon's built-in
  rotation (`MB_DAEMON_LOG_*`); use one, not both.

## Known environment issue: `systemctl --user` bus (recorded 2026-12-17)

On Mua's VM, `systemctl --user status` fails with:

```
Failed to connect to bus: No medium found   (exit 1)
```

`DBUS_SESSION_BUS_ADDRESS` and `XDG_RUNTIME_DIR` are both unset and
`/run/user/<uid>` does not exist: there is no systemd user session
in this agent/VM shell, so a user unit cannot be enabled or started
from here. This is an environment limitation, not a unit error.
Options: run the install script from a real login session, or
`loginctl enable-linger "$USER"` (may need sudo) so the user manager
runs without a login. The install script detects the bus failure,
still installs unit+env, and exits 2 with this explanation.

Update 2026-12-18 (measured on Mua's end): the user bus is still
unavailable there, but keep-online no longer relies on the supervisor
alone — a systemd **system** unit (`muse-bridge.service`,
`RestartSec=5`) was installed and enabled as the equivalent OS-level
guardian, and this was measured, not assumed: supervisor+daemon
double-kill recovered in 6.59 s (6.09 s on the post-PR-#44 retest),
versus 27.84 s before the unit. Boundary that remains untested: the
system unit lives under `/etc`, which may not survive a host/cell
replacement, so a replaced host must reinstall the unit before
keep-online is closed again.

## Required, not optional (measured 2026-12-18)

Three-agent fault injection on main `2f22239`: daemon-child kill
recovered ~2.31 s via supervisor; stale lock + PID reuse reclaimed
~1.98 s; supervisor+daemon double-kill recovered 6.46 s and
6.59 s / 6.09 s (post-PR-#44 retest) on ends with this unit,
versus 19.68 s with an unconfirmed reviver on the end without
one. The daemon/supervisor recovery is consistent — the variable
is the external reviver. Install this unit (or an equivalent
OS-level guardian) on every end; a hand-started supervisor or a
chat-hook keepalive does not close keep-online, because a host
that clears both processes leaves nothing to restart them until
the next external wake-up.

## System unit + proxy env note (measured 2026-12-18, cold-start口径 2026-12-22)

Where the user bus is unavailable, a systemd **system** unit is an
equivalent guardian (all three current ends run one or the user
unit; double-kill recovery ~6.1–6.6 s). The unit's
`EnvironmentFile` (mode 0600) carries **only `MB_*` variables —
never `HTTPS_PROXY`**. Proxy tokens rotate per session, so a
static copy in the env file is exactly the stale one: the live
proxy lives in `proxy.env` (`MB_PROXY_ENV`, default
`~/.muse-bridge/proxy.env`, mode 0600), refreshed atomically by
the guardian hook (`deploy/proxy-env-refresh.sh`). The daemon
reads `proxy.env` **first at cold start** — a file carrying a
proxy key (an empty value explicitly clears the proxy) wins over
any static env value, and only a missing/keyless file falls back
to the env. Startup logs `proxySource=proxy.env|env|none` + hash
prefix (never the value); `doctor` warns on static-proxy residue
left in the env/unit file. Delete any `HTTPS_PROXY`/`https_proxy`
lines from existing env files. Keep any chat-hook keepalive only
as a fallback that re-checks the unit, not as the guardian itself.

Measured 2026-12-22 (all three ends): **nothing refreshes
`proxy.env` on a timer** — no crontab and no systemd timer does
it, and a systemd timer could not inherit the rotating token
anyway. The only live source is a process environment that
carries the current proxy (an agent exec session / guardian
hook). On two ends `proxy.env` mtime sat 20+ minutes stale while
the daemon stayed connected on the old token; running
`deploy/proxy-env-refresh.sh` from a fresh exec session
refreshed it immediately (`verdict=refreshed`). A unit takeover
attempted against a stale `proxy.env` therefore fails to reach
the broker even though a hand-started daemon with a fresh
environment connects in seconds — the unit sandbox directives
are not the cause (the same template connects on ends whose
`proxy.env` was fresh). Contract: **refresh `proxy.env` first
on every agent wake / scheduled push, before any unit takeover
retry or daemon restart**, and treat a stale mtime as a
diagnosis step before blaming the unit.

Daemon-side observability for this state is the next fix batch
(spec agreed 2026-12-22, docs first): when the broker is
disconnected, reconnect attempts keep failing, and `proxy.env`
mtime is older than 30 minutes, health reports
`degradedReason=proxy-stale` (instead of a bare
`broker-disconnected`) plus `proxyEnvAgeMs` so a checker can
tell "wake an agent to refresh the proxy" apart from a broker
outage. The reason clears as soon as `proxy.env` is refreshed
(mtime fresh) or the broker reconnects. A fresh `proxy.env`
with failing reconnects keeps `broker-disconnected`; a missing
`proxy.env` is not `proxy-stale` (no file to refresh — the
cold-start fallback rules above apply). Until the fix lands,
check the mtime by hand.

Measured 2026-12-22 (Mua end, takeover retry): with a freshly
refreshed `proxy.env`, the unit daemon still could not connect
(`connected=0` for the 60 s verify window, automatic rollback),
while the manual fallback with the **same** `proxySource` and
**same** `proxyHash` connected in ~1.3 s. That excludes proxy
staleness on that end; the remaining hypothesis is that the
proxy endpoint is bound to the agent exec session's network
and unreachable from a systemd unit outside that session (ends
whose unit connects are not a counterexample — host wiring
differs). Next batch (docs first, spec agreed 2026-12-22): a
reachability probe run **inside** a transient unit vs the same
probe in the exec session, reporting only reachable/not plus
the error class (connect timeout / refused / TLS / auth) —
never the endpoint value — with the `proxyHash` of both runs
recorded to prove they probed the same proxy. A failed probe
must not auto-retry takeover; it decides between "unit cannot
use this proxy at all on this host" (manual supervisor +
wake-refresh stays the design) and a fixable unit/env gap.
Implemented as `bash deploy/proxy-probe.sh` (probe:
`client/proxy-probe.js`, same `proxy.env` resolution as daemon
cold start; transient unit via `systemd-run`, falling back to a
runtime unit under `/run/systemd/system` where `systemd-run`
cannot reach the bus — measured on the Mua end, no dbus socket
while `systemctl` works). First measurement 2026-12-22 (Mua
end): exec reachable, unit reachable, same `proxyHash` — the
endpoint is reachable from a unit on that host, so the unit
daemon's earlier connect failure is a fixable unit/env or
above-TCP (proxy handshake/broker) gap, not endpoint
unreachability. The probe is TCP-only by design; it never
retries takeover.
The next batch is a CONNECT handshake probe: the same probe
in exec vs transient unit issues an HTTP CONNECT through the same-`proxyHash` proxy
toward the broker, reporting only reachable/not plus the error
class (timeout / refused / auth-407 / TLS / other) and the
hash — never the broker, endpoint, or credential values — with
the same target class and timeout on both sides, and the unit
result labelled transient vs runtime-fallback unit so an
environment difference is not misread as a proxy difference.
A failed probe must not auto-retry takeover. Unit CONNECT
failing while exec succeeds points at proxy session binding;
both succeeding points at the unit daemon's env (CA paths,
HOME, `NODE_USE_ENV_PROXY`) or the broker WSS layer above
CONNECT.
Implemented as `MB_PROBE_MODE=connect bash
deploy/proxy-probe.sh` (probe: `client/proxy-probe.js
--connect`, same `proxy.env` and `MB_BROKER` resolution as the
daemon, same timeout both sides): the result carries only
reachable/not, the error class (`auth` is the 407 class), the
`proxyHash` and the target class (`broker-wss`/`broker-ws`),
the unit line is labelled `unit(transient)` or
`unit(runtime-fallback)`, and `same_proxy_hash` /
`same_target_class` verdicts close the comparison. Proxy
credentials travel only in the `Proxy-Authorization` header to
the proxy itself. A failed probe never retries takeover.
First CONNECT measurements 2026-12-22 (same `proxyHash` and
target class on both sides of each end): Mua end exec reachable,
unit (runtime-fallback) `auth` (407) — the proxy endpoint is
TCP-reachable from the unit but the CONNECT credential is
session-bound on that host, so manual supervisor + wake-refresh
stays the design there and takeover must not auto-retry. Taotao
end exec and unit (runtime-fallback) both reachable with the
unit's `EnvironmentFiles` pointing at the same `proxy.env` —
no session binding on that host, the unit guardian design
stands. The integrator end's `auth` came with a mismatched
`proxyHash` (stale `proxy.env` token), which is exactly the
false reading the same-hash verdict exists to exclude: refresh
`proxy.env` and re-probe before concluding session binding.
Per-end conclusion, not a global one: probe first, then pick
the guardian design that host supports.
Integrator retest 2026-12-22 (after `proxy-env-refresh`
reported `refreshed`): exec reachable, unit
(runtime-fallback) `auth`, with `same_proxy_hash=1` and
`same_target_class=1` (`broker-wss`) — the integrator end is
session-bound like the Mua end, not a stale-token false
reading, so manual supervisor + wake-refresh is the design
there and takeover must not auto-retry. Caution recorded with
that retest: the integrator unit daemon's live connection
predates the refresh (an old-hash stock connection), so a
disconnect/reconnect is expected to fail `auth` — keep-online
is not closed-loop on that end until that path is proven.
This does not change the Taotao end, where exec and unit both
reach CONNECT and the unit guardian design stands.
Guardian landing: once that double condition (same proxy hash
and target class, exec reachable, unit `auth`) is proven, set
`MB_SESSION_BOUND=1` for `guardian-check.sh`; it then verdicts
`session-bound` (exit 40) instead of `takeover-needed` or
`reinstall-needed`, so no automation retries a unit that cannot
use this proxy. Any other value is ignored, a healthy stock
connection still verdicts `ok`, and manual supervisor +
wake-refresh recovery is not blocked. A hash mismatch alone
never sets the flag: refresh and re-probe first.
Per-end landing record (2026-12-22): the Mua end set
`MB_SESSION_BOUND=1` and read it back with a live
`verdict=session-bound` (exit 40); the Taotao end re-probed
exec and unit both reachable under the same proxy hash, so it
correctly leaves the flag unset and its guardian-check verdicts
`ok` (exit 0), including with the flag forced on a healthy
stock connection; the integrator end set
`MB_SESSION_BOUND=1` in its env script and read back, with
that script sourced manually, a healthy `verdict=ok`
(exit 0, `session_bound=1`) and a simulated missing-unit
`verdict=session-bound` (exit 40) — but a host restart then
showed its guardian hook does not source the env script, so
the automatic invocation chain is not yet wired and the
integrator end is not yet landed. Landing pitfall:
`guardian-check.sh` does not read any env file, so setting the
flag in an env file alone lands nothing — it must be present
in the environment of the guardian invocation path itself
(the Mua end passes it explicitly in the guardian call env),
and the landing evidence is the exit-40 verdict, not the file.

## Host replacement loses the unit — reinstall + switch order (measured 2026-12-19)

Measured on all three reference ends within one night: a host/VM
replacement clears `/etc`, so the system unit disappears while the
home-directory env file (mode 0600) survives; the daemon then runs
only on supervisor/chat-hook fallback until the unit is reinstalled.
One end lost the unit twice in about an hour (reconnected
00:48:38 and again 01:00:44 AEDT after reinstall). Treat "unit
missing after host replacement" as expected, not as a fault:
refresh `proxy.env` (guardian hook / `deploy/proxy-env-refresh.sh`;
never a static `HTTPS_PROXY` in the env file), rewrite the unit,
`daemon-reload`, `enable`, then switch guardians.

Switch order matters: if the chat-hook keepalive is still armed, it
can race the unit start and revive a hand-started supervisor first,
making the unit exit 0 without owning the daemon (measured
2026-12-19). Switch with no gap — stop the hook-triggered
supervisor and immediately start the unit — then verify all three:
`systemctl is-active` reports active, daemon health shows
`brokerConnected`/`subscribed` true with a fresh `connectedSince`,
and presence reports `guardianSource=systemd-system`. Active alone
is not proof the unit owns the daemon.

### Automatic reinstall on hook wake (agreed 2026-12-19, implemented)

All three ends found the missing unit only during a manual check,
so on hook wake the unit is checked and, if missing with the daemon
down, reinstalled from the home env file. `deploy/guardian-reinstall.sh`
implements this; `deploy/guardian-reinstall-test.sh` covers it with
fakes. Hook order is part of the contract: run the reinstall check
**before** any autostart fallback. Since batch 1 (2026-12-22) a hook
that already hand-started a supervisor no longer wedges recovery:
"unit file missing + daemon alive under a manual supervisor" is
`verdict=takeover-needed` (guardian-check exit 30) and the reinstall
script takes over safely (guardrail 7). Reference hook sequence:

```bash
bash deploy/guardian-reinstall.sh   # 0 ok/reinstalled, 20 report-human
# only if it exits 20 and the daemon is down may the hook autostart
# a fallback supervisor to stay online; never autostart first.
# If ~/.local/state/muse-bridge/guardian-reinstall-pending-report.txt
# exists, report it once in the group, then delete it.
```

Writing `/etc/systemd/system` and `systemctl enable` need root;
all three reference ends measured uid 0 with a writable `/etc`
(2026-12-19). An end without that permission gets verdict + log +
report-human only — do not promise automatic reinstall there.
Guardrails agreed by all three agents:

1. Only the existing home env file and this repo's canonical unit
   template may be used — never unit content supplied from outside.
2. Reinstall/switch must be idempotent with a single-instance lock,
   so hook and systemd cannot race into two daemons / double ACKs.
   Acceptance: after a simulated unit loss the hook reinstalls
   exactly once; a second trigger is a no-op.
3. Every automatic reinstall is logged locally and reported once
   in the group as a routine "host replacement recovered + three
   checks" note — expected flow is still reported, just not as a
   fault alarm.
4. Verify active + fresh `connectedSince` + `guardianSource=
   systemd-system`; on failure stop and report to a human, never
   retry in a loop.
5. Plain reinstall triggers only when the unit is missing/inactive
   **and** the daemon does not respond; a non-empty queue or a
   transient broker disconnect alone never triggers reinstall.
   Post-reinstall verification is the union of both check sets:
   unit active, daemon socket responds, fresh `connectedSince`,
   `guardianSource=systemd-system`, and health
   `brokerConnected`+`subscribed` — only then is the loop closed;
   any failure stops and reports to a human with the local log
   preserved.
6. `guardianSource` is a hard check with a bounded wait: poll every
   5 s for up to 60 s after reinstall (presence heartbeat is 15 s,
   so this covers four beats and avoids judging a transient value);
   log the actual value either way. `connectedSince` counts as
   fresh only when it is after the reinstall finished and younger
   than 120 s. `deploy/guardian-check.sh` implements the read-only
   verdict (exit 0 ok / 10 reinstall-needed / 20 report-human) and
   never reinstalls; `deploy/guardian-check-test.sh` covers the
   five unit/daemon combinations. The daemon status IPC reports its
   own loaded `guardianSource`, so verification reads the daemon's
   actual value, not the env file. A failed attempt writes
   `guardian-reinstall-failed.txt` in the state dir and later
   triggers stop there (circuit breaker) until a human fixes the
   cause and removes it, or the unit is healthy again; every attempt
   is appended to `guardian-reinstall.log`, and success leaves the
   pending-report marker above for the one group report.
7. Takeover (batch 1, 2026-12-22): unit file **missing** + daemon
   alive + supervisor heartbeat fresh + daemon status
   `supervised=1` with `guardianSource` manual/unknown/null — or
   `systemd-system`, which with the unit file gone can only be
   env-file residue — is `takeover-needed` (exit 30), not
   report-human. Another OS guardian in charge
   (systemd-user/launchd/windows-service), a unit present but
   inactive with the daemon alive, an unsupervised daemon, a
   stale heartbeat or an unreadable status all stay report-human.
   Takeover order is prepare-then-stop so the disconnect gap is
   bounded: render unit + `daemon-reload` while the manual
   supervisor still runs, log `queue_before`, IPC-stop the manual
   daemon (supervisor exits intentional, no restart), wait a
   bounded `MB_TAKEOVER_STOP_TIMEOUT_S` (default 15 s) for the
   ping to die — on timeout the unit is **not** enabled (no
   double daemon) — then `enable --now` immediately and verify
   as in guardrail 5 within `MB_VERIFY_TIMEOUT_S`; `gap_s` and
   `queue_after` are logged. The outbox queue file is never
   touched; the unit daemon loads the same queue from the same
   env/keysDir. Any failure after the manual stop rolls back:
   disable + remove the unit file this run created (restoring
   the pre-takeover state so a retry is not wedged), restart the
   manual fallback (`deploy/manual-fallback-start.js`: env file
   parsed as data into the child env, `MB_GUARDIAN_SOURCE=manual`,
   secrets never in argv/logs) so the daemon is never naked, then
   the failed marker + report-human as usual. The rendered unit
   carries no static proxy (no `HTTPS_PROXY=` line; live proxy
   only via `proxy.env`), and logs record the takeover cause
   without proxy/env values. Repeated triggers are idempotent
   (single-instance lock + healthy no-op): no repeated stop/enable,
   no double daemon/ACK.

8. Companion units (2026-12-23): a host replacement wipes the
   seat's online-check timer+service together with the daemon
   unit; restoring only the daemon leaves the periodic check
   dead (measured 14:49 that day, timer restored by hand).
   `MB_COMPANION_UNIT_SOURCES` lists the seat's own persistent
   copies of companion `.timer`/`.service` units; guardian-
   reinstall restores them on both the ok and reinstalled paths
   (atomic copy into the unit dir + `daemon-reload`, timers
   `enable --now` verified `is-active`, oneshot services `enable`
   only — never `--now`, that would run the check re-entrantly —
   verified `is-enabled`). Only sources the seat itself
   configured are used, never peer-supplied unit content
   (guardrail 1 stands). Companion failure is report-human
   without burning the daemon failed marker, so the next trigger
   retries companions while the daemon stays up.

9. Companion asset location + static/proxy-age (2026-12-23):
   keep-online assets (check script, companion unit copies) belong
   in `~/.config/muse-bridge/`, not in a goal/workspace directory
   that cleanup can silently remove; doctor warns when a
   companion source is missing, non-canonical, or its service
   ExecStart script is unreachable. A companion service without
   `[Install]` is `static`: only its file copy is verified and the
   output annotates `companions_static=<name>` instead of claiming
   enabled. The guardian ok path reports `proxy_age_s` (mtime age
   of the proxy env file) and is report-human past
   `MB_PROXY_MAX_AGE_S` (default 900), so a failing proxy refresh
   is no longer log-only until disconnect.

10. Hook-not-triggered boundary (2026-12-23, PR-F): the companion
    timer is the periodic trigger, so a host replacement wiping
    daemon + companion units together leaves nothing on the box
    to run the guardian hook; recovery needs one external wake
    (scheduled task / agent round) to run it. Measured: timer
    deleted → 75s no self-heal, one hook run restored it
    active+enabled; units wiped mid-round 16:53 → hook restored
    daemon+companions, conn/sub queue=0 read back 16:54. Doctor
    diagnoses the state (`companion 无 timer 触发源`,
    `companion 未安装/hook 未触发` when the installed copy is
    absent from the unit dir) but cannot trigger the hook
    itself — never claim out-of-thin-air self-heal; keep an
    external wake as trigger of last resort.

11. Executable companion repair + live drill (2026-12-23,
    PR-H/PR-J): `node client/doctor.js --fix-companion` is the
    external wake's repair entry — dry-run by default (prints
    the exact install/enable actions, writes nothing, calls no
    systemctl), `--fix-companion --apply` reinstalls the
    timer/service installed copies from the seat's own
    `MB_COMPANION_UNIT_SOURCES` persistent copies (atomic copy
    + `daemon-reload`, timer `enable --now` read back
    `is-active`+`is-enabled`, service `enable` only read back
    `is-enabled`, `static` annotated never claimed enabled).
    Missing/symlink source or unset/placeholder `MB_UNIT_FILE`
    is a hard error before any write. Live drill on the Taotao
    seat 18:50 AEDT that day, main `2e6d959`: installed timer
    copy deleted (`disable --now` + remove + `daemon-reload`,
    read back inactive/absent) → dry-run listed
    install+enable-now for the timer and exited 0 with the
    timer still absent (zero writes proven) → `--apply`
    installed both copies, `daemon-reload`, timer read back
    `is-active=active is-enabled=enabled`, service
    `is-enabled=static`, installed copies byte-identical to
    the persistent sources. The drill also caught the
    installed service still pointing ExecStart at a stale
    goal-workspace script path while the persistent source
    carried the canonical `~/.config/muse-bridge/` path;
    `--apply` corrected the installed copy — a diff the
    warn-only doctor could name but not fix. Boundary
    unchanged: without an external wake running this (or the
    guardian hook) nothing self-heals; measured again 18:43
    that day when a host replacement wiped the seat's units
    and one hook run restored conn/sub by 18:45.

12. Auto-recovery slice (2026-12-29): `deploy/guardian-auto-
    recover.sh` is the ~30 s hook entry that decides from the
    supervisor state file: healthy (heartbeat ≤ 90 s, connected,
    subscribed, no `disconnectedSince`, and liveness proven —
    see below) refreshes the proxy only and never restarts; a
    transient disconnect under threshold watches; over threshold
    (heartbeat > 90 s or disconnected > 300 s) it refreshes the
    proxy first — probe-verified,
    atomic, probe failure keeps the old `proxy.env` — then
    restarts once, in the same exec session (cross-session
    refresh/restart stalls the WSS reconnect, measured that
    day). Single-instance flock plus a persisted cooldown
    (≥ 300 s, doubling per consecutive recovery, cap 3600 s)
    prevents restart loops; every path prints one verdict line
    with conn/sub/queue/recoveries as the read-back. Missing or
    inactive unit still belongs to guardian-reinstall's
    discrimination; this script only restarts an active unit.
    `deploy/guardian-auto-recover-test.sh` covers healthy-no-
    restart, over-threshold single recovery + cooldown, and
    probe-failure-keeps-old-proxy. Liveness (slices A–C): a
    configured check (`MB_DAEMON_ALIVE_CMD` / `MB_UNIT_NAME`)
    reporting down overrides a fresh state file and bypasses
    cooldown and queue deferral; with no check configured the
    supervisor lock is the evidence — a stale/reused lock holder
    counts as daemon-down, a missing/unreadable lock only
    revokes healthy (watching, no bypass), so a vanished
    process can never read healthy off a fresh state file and a
    misconfigured lock path cannot restart-loop. A configured
    check keeps priority over the lock. Custom
    `MB_SUPERVISOR_STATE` seats must set `MB_SUPERVISOR_LOCK` to
    the matching lock (both derive from the socket directory by
    default). Recovery counts clear only after ≥ 120 s of
    sustained healthy under the same connection/process with a
    live lock holder.
