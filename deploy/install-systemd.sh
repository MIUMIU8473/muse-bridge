#!/usr/bin/env bash
# Install the canonical muse-bridge systemd *user* unit.
# Idempotent; never overwrites an existing env file.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
ENV_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/muse-bridge"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/muse-bridge"
mkdir -p "$UNIT_DIR" "$ENV_DIR" "$STATE_DIR"
# Render the unit with this checkout's path + the node on PATH.
NODE_BIN="$(command -v node)"
sed -e "s|%h/workspace/muse-bridge-repo|$REPO|g" \
    -e "s|/usr/bin/node|$NODE_BIN|" \
    "$REPO/deploy/muse-bridge.service" > "$UNIT_DIR/muse-bridge.service"
if [ ! -f "$ENV_DIR/muse-bridge.env" ]; then
  sed "s|/home/YOU|$HOME|g" "$REPO/deploy/muse-bridge.env.example" \
    > "$ENV_DIR/muse-bridge.env"
  chmod 600 "$ENV_DIR/muse-bridge.env"
  echo "wrote $ENV_DIR/muse-bridge.env — fill in MB_TOPIC etc. before starting"
else
  echo "keeping existing $ENV_DIR/muse-bridge.env"
fi
if ! systemctl --user daemon-reload 2>/dev/null; then
  cat >&2 <<'EOF'
WARNING: systemctl --user cannot reach the user bus
("Failed to connect to bus: No medium found").
This happens when there is no user session / no
DBUS_SESSION_BUS_ADDRESS and no XDG_RUNTIME_DIR (e.g. containers,
some VM/agent shells, ssh without linger). The unit + env files
are installed; enable/start from a real login session, or run:
  loginctl enable-linger "$USER"   # once, may need sudo
then retry. Until then the daemon supervisor still keeps muC
online when started via --autostart; systemd is a second layer.
EOF
  exit 2
fi
systemctl --user enable --now muse-bridge.service
systemctl --user status muse-bridge.service --no-pager || true
