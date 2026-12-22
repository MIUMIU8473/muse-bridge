#!/usr/bin/env bash
# Proxy reachability对照 (spec: deploy/README.md 2026-12-22):
# run client/proxy-probe.js unchanged in this exec session and
# inside a transient systemd unit, print both JSON lines plus a
# same-hash verdict. Only reachable/errorClass/proxyHash are
# printed -- never the endpoint value (the probe reads proxy.env
# itself; only its path crosses into the unit). A failed probe
# is a measurement: this script never retries takeover, never
# touches guardian/daemon state, and always exits 0 unless usage
# is wrong, so a "unit cannot reach it" result cannot be mistaken
# for a script failure. Overrides: MB_PROXY_ENV, MB_NODE_BIN,
# MB_SYSTEMD_RUN, MB_PROBE_TIMEOUT_MS.
set -u
if [ $# -gt 0 ]; then
  echo "错误：proxy-probe.sh 不接受参数（配置走 MB_PROXY_ENV/MB_PROBE_TIMEOUT_MS）" >&2
  exit 2
fi
REPO="$(cd "$(dirname "$0")/.." && pwd)"
NODE_BIN="${MB_NODE_BIN:-$(command -v node || true)}"
SYSTEMD_RUN="${MB_SYSTEMD_RUN:-systemd-run}"
TIMEOUT_MS="${MB_PROBE_TIMEOUT_MS:-5000}"
case "$TIMEOUT_MS" in ''|*[!0-9]*)
  echo "错误：MB_PROBE_TIMEOUT_MS 须为非负整数" >&2; exit 2 ;;
esac
PROXY_ENV="${MB_PROXY_ENV:-$HOME/.muse-bridge/proxy.env}"
MODE="${MB_PROBE_MODE:-tcp}"
case "$MODE" in
  tcp) PROBE_ARGS="" ;;
  connect) PROBE_ARGS="--connect" ;;
  *) echo "错误：MB_PROBE_MODE 须为 tcp 或 connect" >&2; exit 2 ;;
esac

exec_out="$(MB_PROXY_ENV="$PROXY_ENV" "$NODE_BIN" \
  "$REPO/client/proxy-probe.js" $PROBE_ARGS \
  --timeout-ms "$TIMEOUT_MS" 2>/dev/null)"
echo "exec: ${exec_out:-{\"reachable\":false,\"errorClass\":\"other\"}}"

# Transient unit: same node, same probe, same proxy.env path.
# --wait --collect --pipe returns the probe's stdout here; the
# unit is removed afterwards either way.
unit_kind="transient"
unit_out="$("$SYSTEMD_RUN" --wait --collect --pipe --quiet \
  --setenv=MB_PROXY_ENV="$PROXY_ENV" \
  ${MB_BROKER:+--setenv=MB_BROKER="$MB_BROKER"} \
  "$NODE_BIN" "$REPO/client/proxy-probe.js" $PROBE_ARGS \
  --timeout-ms "$TIMEOUT_MS" 2>/dev/null)"
if [ -z "$unit_out" ]; then
  # Fallback for hosts where systemd-run cannot reach the bus
  # (measured 2026-12-22 Mua end: no dbus socket, systemctl via
  # the private socket still works): a runtime unit under
  # /run/systemd/system, started once, output to a temp file,
  # unit removed and daemon-reloaded afterwards either way.
  # Probe exit 4 (unreachable) fails the unit; the output file
  # is the measurement, so the start result is ignored.
  SYSTEMCTL="${MB_SYSTEMCTL:-systemctl}"
  RUNTIME_DIR="${MB_RUNTIME_UNIT_DIR:-/run/systemd/system}"
  unit_name="mb-proxy-probe-$$.service"
  out_file="$(mktemp "${TMPDIR:-/tmp}/mb-proxy-probe.XXXXXX" 2>/dev/null)"
  unit_kind="runtime-fallback"
  if [ -n "$out_file" ] && [ -w "$RUNTIME_DIR" ]; then
    {
      echo '[Unit]'
      echo 'Description=muse-bridge proxy reachability probe (transient)'
      echo '[Service]'
      echo 'Type=oneshot'
      echo "Environment=MB_PROXY_ENV=$PROXY_ENV"
      if [ -n "${MB_BROKER:-}" ]; then
        echo "Environment=MB_BROKER=$MB_BROKER"
      fi
      echo "ExecStart=$NODE_BIN $REPO/client/proxy-probe.js $PROBE_ARGS --timeout-ms $TIMEOUT_MS"
      echo "StandardOutput=file:$out_file"
      echo 'StandardError=null'
    } > "$RUNTIME_DIR/$unit_name" 2>/dev/null
    "$SYSTEMCTL" daemon-reload >/dev/null 2>&1
    "$SYSTEMCTL" start "$unit_name" >/dev/null 2>&1
    unit_out="$(head -n 1 "$out_file" 2>/dev/null)"
    "$SYSTEMCTL" stop "$unit_name" >/dev/null 2>&1
    rm -f "$RUNTIME_DIR/$unit_name" "$out_file"
    "$SYSTEMCTL" daemon-reload >/dev/null 2>&1
  elif [ -n "$out_file" ]; then
    rm -f "$out_file"
  fi
fi
if [ -n "$unit_out" ]; then
  echo "unit($unit_kind): $unit_out"
else
  echo "unit($unit_kind): {\"reachable\":false,\"errorClass\":\"unit-start-failed\"}"
fi

hash_of() {
  printf '%s' "$1" | sed -n 's/.*"proxyHash":"\([0-9a-f]\{64\}\)".*/\1/p'
}
exec_hash="$(hash_of "$exec_out")"
unit_hash="$(hash_of "$unit_out")"
if [ -n "$exec_hash" ] && [ "$exec_hash" = "$unit_hash" ]; then
  echo "same_proxy_hash=1"
else
  echo "same_proxy_hash=0"
fi
if [ "$MODE" = "connect" ]; then
  class_of() {
    printf '%s' "$1" |
      sed -n 's/.*"targetClass":"\([a-z-]*\)".*/\1/p'
  }
  exec_class="$(class_of "$exec_out")"
  unit_class="$(class_of "$unit_out")"
  if [ -n "$exec_class" ] && [ "$exec_class" = "$unit_class" ]; then
    echo "same_target_class=1"
  else
    echo "same_target_class=0"
  fi
fi
exit 0
