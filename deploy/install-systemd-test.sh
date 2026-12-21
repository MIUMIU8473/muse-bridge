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
bad "install-systemd node is directory" MB_NODE_BIN="$TMP"
bad "install-systemd node relative" MB_NODE_BIN=node
printf '#!/bin/sh\necho 16\n' > "$TMP/fakenode"; chmod +x "$TMP/fakenode"
bad "install-systemd node too old" MB_NODE_BIN="$TMP/fakenode"
bad "install-systemd node not node" MB_NODE_BIN=/bin/true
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
# Existing env wider than 0600: regular file tightened, content
# untouched; symlink target reported, never chmodded through.
printf 'MB_TOPIC=sentinel\n' > "$TMP/cfg/muse-bridge/muse-bridge.env"
chmod 644 "$TMP/cfg/muse-bridge/muse-bridge.env"
out="$(XDG_CONFIG_HOME="$TMP/cfg" XDG_STATE_HOME="$TMP/state" MB_SYSTEMCTL_BIN="$TMP/systemctl" bash deploy/install-systemd.sh 2>&1)"; code=$?
if [ "$code" = 0 ] && [ -z "$(find "$TMP/cfg/muse-bridge/muse-bridge.env" -perm /077)" ] \
   && [ "$(cat "$TMP/cfg/muse-bridge/muse-bridge.env")" = "MB_TOPIC=sentinel" ]; then
  echo "ok - install-systemd existing env 644 tightened"; pass=$((pass+1))
else echo "FAIL - env tighten code=$code out=$out"; fail=$((fail+1)); fi
printf 'MB_TOPIC=sentinel\n' > "$TMP/shared.env"; chmod 644 "$TMP/shared.env"
rm "$TMP/cfg/muse-bridge/muse-bridge.env"
ln -s "$TMP/shared.env" "$TMP/cfg/muse-bridge/muse-bridge.env"
out="$(XDG_CONFIG_HOME="$TMP/cfg" XDG_STATE_HOME="$TMP/state" MB_SYSTEMCTL_BIN="$TMP/systemctl" bash deploy/install-systemd.sh 2>&1)"; code=$?
if [ "$code" = 0 ] && [ -n "$(find "$TMP/shared.env" -perm /077)" ] \
   && printf '%s' "$out" | grep -q 'symlink'; then
  echo "ok - install-systemd env symlink reported not chmodded"; pass=$((pass+1))
else echo "FAIL - env symlink code=$code out=$out"; fail=$((fail+1)); fi
# S2: rendered unit carries the sandbox; state/env dirs 0700.
_s2ok=1
for _kv in 'NoNewPrivileges=true' 'UMask=0077' 'PrivateTmp=true' \
  'ProtectSystem=full' 'PrivateDevices=true' 'RestrictSUIDSGID=true'; do
  grep -qx "$_kv" "$TMP/cfg/systemd/user/muse-bridge.service" || _s2ok=0
done
grep -q "^ReadOnlyPaths=$PWD\$" "$TMP/cfg/systemd/user/muse-bridge.service" || _s2ok=0
grep -q "^ReadWritePaths=$TMP/state/muse-bridge\$" "$TMP/cfg/systemd/user/muse-bridge.service" || _s2ok=0
[ -z "$(find "$TMP/state/muse-bridge" -maxdepth 0 -perm /077)" ] || _s2ok=0
[ -z "$(find "$TMP/cfg/muse-bridge" -maxdepth 0 -perm /077)" ] || _s2ok=0
if [ "$_s2ok" = 1 ]; then echo "ok - install-systemd S2 sandbox + 0700 dirs"; pass=$((pass+1));
else echo "FAIL - S2 sandbox/dirs"; fail=$((fail+1)); fi
echo "install-systemd-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
