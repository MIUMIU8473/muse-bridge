#!/usr/bin/env bash
# Install the canonical muse-bridge systemd *user* unit.
# Idempotent; never overwrites an existing env file.
set -euo pipefail
if [ $# -gt 0 ]; then
  case "$1" in --*) _flag="${1%%=*}" ;; *) _flag="(非 flag 参数)" ;; esac
  echo "错误：未知参数 $_flag（用法：bash deploy/install-systemd.sh，无参数）" >&2; exit 1
fi
REPO="$(cd "$(dirname "$0")/.." && pwd)"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
ENV_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/muse-bridge"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/muse-bridge"
# Check node before creating anything: a missing node must fail
# loudly, not leave half-installed directories behind.
NODE_BIN="${MB_NODE_BIN:-$(command -v node || true)}"
if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then
  echo "错误：没找到可执行的 Node.js（PATH 里没有 node）。请先安装 Node 18 或更新版本：https://nodejs.org" >&2; exit 1
fi
# Paths are rendered with sed: | & \ would corrupt the unit/env.
for _p in "$REPO" "$HOME" "$NODE_BIN" "$UNIT_DIR" "$ENV_DIR" "$STATE_DIR"; do
  case "$_p" in *'|'*|*'&'*|*'\'*|*'%'*|*' '*|*'"'*|*';'*|*$'\n'*|*$'\r'*|*$'\t'*)
    echo "错误：路径含特殊字符（| & \\ % 空格 引号 分号 控制字符），无法安全渲染：$_p" >&2; exit 1 ;;
  esac
done
mkdir -p "$UNIT_DIR" "$ENV_DIR" "$STATE_DIR"
# Render to a temp file and mv, so a failed render never truncates
# an existing unit.
_tmp="$(mktemp "$UNIT_DIR/.muse-bridge.service.XXXXXX")"
trap 'rm -f "$_tmp"' EXIT
sed -e "s|%h/workspace/muse-bridge-repo|$REPO|g" \
    -e "s|/usr/bin/node|$NODE_BIN|" \
    -e "s|__MB_ENV_FILE__|$ENV_DIR/muse-bridge.env|" \
    -e "s|__MB_STATE_DIR__|$STATE_DIR|g" \
    "$REPO/deploy/muse-bridge.service" > "$_tmp"
mv "$_tmp" "$UNIT_DIR/muse-bridge.service"
trap - EXIT
if [ ! -f "$ENV_DIR/muse-bridge.env" ]; then
  _tmp="$(mktemp "$ENV_DIR/.muse-bridge.env.XXXXXX")"
  trap 'rm -f "$_tmp"' EXIT
  sed "s|/home/YOU|$HOME|g" "$REPO/deploy/muse-bridge.env.example" \
    > "$_tmp"
  mv "$_tmp" "$ENV_DIR/muse-bridge.env"
  trap - EXIT
  chmod 600 "$ENV_DIR/muse-bridge.env"
  echo "wrote $ENV_DIR/muse-bridge.env — fill in MB_TOPIC etc. before starting"
else
  echo "keeping existing $ENV_DIR/muse-bridge.env"
fi
if ! "${MB_SYSTEMCTL_BIN:-systemctl}" --user daemon-reload 2>/dev/null; then
  cat >&2 <<'EOF'
WARNING: "${MB_SYSTEMCTL_BIN:-systemctl}" --user cannot reach the user bus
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
"${MB_SYSTEMCTL_BIN:-systemctl}" --user enable --now muse-bridge.service
"${MB_SYSTEMCTL_BIN:-systemctl}" --user status muse-bridge.service --no-pager || true
