#!/usr/bin/env bash
# install-systemd.sh: bad usage fails before creating anything;
# happy path renders unit+env with a fake systemctl.
set -u
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
printf '#!/bin/sh\nexit 0\n' > "$TMP/systemctl"; chmod +x "$TMP/systemctl"
pass=0; fail=0
bad() { # name env... -- args...
  name="$1"; shift
  out="$(env XDG_CONFIG_HOME="$TMP/cfg" XDG_STATE_HOME="$TMP/state" "$@" bash deploy/install-systemd.sh 2>&1)"; code=$?
  if [ "$code" = 1 ]; then echo "ok - $name"; pass=$((pass+1));
  else echo "FAIL - $name code=$code out=$out"; fail=$((fail+1)); fi
}
out="$(bash deploy/install-systemd.sh --nope 2>&1)"; code=$?
[ "$code" = 1 ] && echo "ok - install-systemd unknown argument" && pass=$((pass+1)) || { echo "FAIL direct code=$code"; fail=$((fail+1)); }
bad "install-systemd node missing" MB_NODE_BIN=/nonexistent
bad "install-systemd ampersand path" XDG_CONFIG_HOME="$TMP/a&b"
if [ ! -e "$TMP/cfg" ]; then echo "ok - install-systemd failures create nothing"; pass=$((pass+1));
else echo "FAIL - failures created $TMP/cfg"; fail=$((fail+1)); fi
out="$(XDG_CONFIG_HOME="$TMP/cfg" XDG_STATE_HOME="$TMP/state" MB_SYSTEMCTL_BIN="$TMP/systemctl" bash deploy/install-systemd.sh 2>&1)"; code=$?
if [ "$code" = 0 ] && [ -f "$TMP/cfg/systemd/user/muse-bridge.service" ] && [ -f "$TMP/cfg/muse-bridge/muse-bridge.env" ]; then
  echo "ok - install-systemd happy path renders unit+env"; pass=$((pass+1))
else echo "FAIL - happy path code=$code out=$out"; fail=$((fail+1)); fi
if grep -q '__MB_' "$TMP/cfg/systemd/user/muse-bridge.service"; then echo "FAIL - placeholder residue"; fail=$((fail+1));
else echo "ok - install-systemd no placeholder residue"; pass=$((pass+1)); fi
if grep -q "EnvironmentFile=$TMP/cfg/muse-bridge/muse-bridge.env" "$TMP/cfg/systemd/user/muse-bridge.service" && grep -q "append:$TMP/state/muse-bridge/daemon.log" "$TMP/cfg/systemd/user/muse-bridge.service"; then
  echo "ok - install-systemd XDG env/state rendered"; pass=$((pass+1))
else echo "FAIL - XDG render"; fail=$((fail+1)); fi
bad "install-systemd percent path" XDG_CONFIG_HOME="$TMP/a%b"
bad "install-systemd space path" XDG_CONFIG_HOME="$TMP/a b"
bad "install-systemd semicolon path" XDG_CONFIG_HOME="$TMP/a;b"
bad "install-systemd quote path" XDG_CONFIG_HOME="$TMP/a\"b"
if grep -q 'su <your-user> <your-group>' deploy/muse-bridge.logrotate && grep -q 'logrotate' deploy/README.md; then
  echo "ok - logrotate su guidance present"; pass=$((pass+1))
else echo "FAIL - logrotate su guidance"; fail=$((fail+1)); fi
echo "install-systemd-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
