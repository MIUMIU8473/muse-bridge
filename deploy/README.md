# deploy/ — keep-online guardian deployment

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
runs without a login. Until then, muC keep-online relies on the
daemon supervisor itself (started via `--autostart`), which is the
primary guardian; systemd is the second layer that restarts the
supervisor after reboot/crash. The install script detects the bus
failure, still installs unit+env, and exits 2 with this explanation.
