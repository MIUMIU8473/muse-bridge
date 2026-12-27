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
PROXY_ENV_FILE="${MB_PROXY_ENV_FILE:-${MB_PROXY_ENV:-$HOME/.muse-bridge/proxy.env}}"
# Check node before creating anything: a missing node must fail
# loudly, not leave half-installed directories behind.
NODE_BIN="${MB_NODE_BIN:-$(command -v node || true)}"
# Absolute path, regular file, executable, Node >=18 (bounded
# probe): a directory passes -x and a relative path renders a
# crash-looping unit. All checked before creating anything.
node_ok=1
case "$NODE_BIN" in /*) ;; *) node_ok=0 ;; esac
if [ "$node_ok" = 1 ] && { [ ! -f "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; }; then node_ok=0; fi
if [ "$node_ok" = 1 ]; then
  if command -v timeout >/dev/null 2>&1; then
    _major="$(timeout 5 "$NODE_BIN" -p 'process.versions.node.split(".")[0]' 2>/dev/null || true)"
  else
    _major="$("$NODE_BIN" -p 'process.versions.node.split(".")[0]' 2>/dev/null || true)"
  fi
  case "$_major" in ''|*[!0-9]*) node_ok=0 ;; *) [ "$_major" -ge 18 ] || node_ok=0 ;; esac
fi
if [ "$node_ok" != 1 ]; then
  echo "错误：没找到 Node 18+ 的绝对路径可执行文件（MB_NODE_BIN/PATH）。请先安装 Node 18 或更新版本：https://nodejs.org" >&2; exit 1
fi
# A directory where the unit/env file belongs would swallow the
# rendered tmp file via mv; refuse before creating anything.
if [ -d "$UNIT_DIR/muse-bridge.service" ] || [ -d "$ENV_DIR/muse-bridge.env" ]; then
  echo "错误：unit/env 目标路径是目录，无法安装" >&2; exit 1
fi
# Paths are rendered with sed: | & \ would corrupt the unit/env.
for _p in "$REPO" "$HOME" "$NODE_BIN" "$UNIT_DIR" "$ENV_DIR" "$STATE_DIR" "$PROXY_ENV_FILE"; do
  case "$_p" in *'|'*|*'&'*|*'\'*|*'%'*|*' '*|*'"'*|*';'*|*$'\n'*|*$'\r'*|*$'\t'*)
    echo "错误：路径含特殊字符（| & \\ % 空格 引号 分号 控制字符），无法安全渲染：$_p" >&2; exit 1 ;;
  esac
done
mkdir -p "$UNIT_DIR" "$ENV_DIR" "$STATE_DIR"
# S2: state/env dirs are owner-only (0700) and must belong to
# the installing user; a directory owned by someone else would
# put the 0600 env and daemon state under another account's
# control. A symlink is reported, never chmodded through.
for _d in "$ENV_DIR" "$STATE_DIR"; do
  if [ -L "$_d" ]; then
    echo "WARNING: $_d is a symlink; not chmodding through it — ensure the target is 0700 and owned by you" >&2
  elif [ "$(stat -c %u "$_d" 2>/dev/null || echo -1)" != "$(id -u)" ]; then
    echo "错误：$_d 不属于当前用户，拒绝安装（state/env 必须与运行用户 owner 一致）" >&2; exit 1
  else
    chmod 700 "$_d"
  fi
done
# Render to a temp file and mv, so a failed render never truncates
# an existing unit.
_tmp="$(mktemp "$UNIT_DIR/.muse-bridge.service.XXXXXX")"
trap 'rm -f "$_tmp"' EXIT
sed -e "s|%h/workspace/muse-bridge-repo|$REPO|g" \
    -e "s|/usr/bin/node|$NODE_BIN|" \
    -e "s|__MB_ENV_FILE__|$ENV_DIR/muse-bridge.env|" \
    -e "s|__MB_PROXY_ENV_FILE__|$PROXY_ENV_FILE|" \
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
  # Env holds the private topic: tighten a group/other-readable
  # regular file to 0600 (content never read/printed); a symlink
  # is only reported, never chmodded through to a shared target.
  if [ -L "$ENV_DIR/muse-bridge.env" ]; then
    if [ -n "$(find "$ENV_DIR/muse-bridge.env" -perm /077 2>/dev/null)" ]; then
      echo "WARNING: env is a symlink with group/other-readable target; not chmodding through symlink — tighten the target yourself" >&2
    fi
  elif [ -n "$(find "$ENV_DIR/muse-bridge.env" -perm /077 2>/dev/null)" ]; then
    chmod 600 "$ENV_DIR/muse-bridge.env"
    echo "tightened existing env permissions to 0600"
  fi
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
