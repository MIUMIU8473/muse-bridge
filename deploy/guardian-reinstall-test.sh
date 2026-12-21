#!/usr/bin/env bash
# guardian-reinstall.sh tests with fake systemctl/daemon (no real
# systemd touched). Covers: ok no-op, reinstall success + second
# trigger no-op, report-human states, enable failure circuit
# breaker, guardianSource mismatch verification failure.
set -u
cd "$(dirname "$0")/.."
pass=0; fail=0
ok() { echo "ok - $1"; pass=$((pass+1)); }
bad() { echo "FAIL - $1: $2"; fail=$((fail+1)); }

setup() { # fresh sandbox in $TMP
  TMP="$(mktemp -d)"
  mkdir -p "$TMP/state" "$TMP/unitdir"
  printf 'MB_TOPIC=fake\n' > "$TMP/env"
  # Fake systemctl: active iff $TMP/active exists; enable creates it
  # unless $TMP/enable-fails exists; counts enable attempts.
  cat > "$TMP/systemctl" <<EOF
#!/bin/sh
case "\$1" in
  is-active) [ -f "$TMP/active" ] ;;
  daemon-reload) exit 0 ;;
  enable)
    echo x >> "$TMP/enable-count"; echo "\$@" >> "$TMP/enable-args"
    [ -f "$TMP/enable-fails" ] && exit 1
    touch "$TMP/active"; exit 0 ;;
  *) exit 0 ;;
esac
EOF
  # Fake daemon: ping ok iff active (daemon runs under the unit)
  # unless $TMP/daemon-alive forces it; status reports fresh
  # connectedSince and guardianSource from $TMP/guardian-source.
  cat > "$TMP/ping" <<EOF
#!/bin/sh
[ -f "$TMP/active" ] || [ -f "$TMP/daemon-alive" ]
EOF
  cat > "$TMP/status" <<EOF
#!/bin/sh
[ -f "$TMP/active" ] || exit 1
gs="\$(cat "$TMP/guardian-source" 2>/dev/null || echo systemd-system)"
printf '{"ok":true,"health":{"connectedSince":"%s"},"guardianSource":"%s"}\n' \
  "\$(date -u +%Y-%m-%dT%H:%M:%SZ)" "\$gs"
EOF
  chmod +x "$TMP/systemctl" "$TMP/ping" "$TMP/status"
}
run_reinstall() {
  MB_UNIT_FILE="$TMP/unitdir/muse-bridge.service" \
  MB_SYSTEMCTL="$TMP/systemctl" \
  MB_DAEMON_PING="$TMP/ping" \
  MB_DAEMON_STATUS_CMD="$TMP/status" \
  MB_ENV_FILE="$TMP/env" \
  MB_STATE_DIR="$TMP/state" \
  MB_HEARTBEAT_AGE_S=5 \
  MB_VERIFY_POLL_S=0 MB_VERIFY_TIMEOUT_S=2 \
    bash deploy/guardian-reinstall.sh 2>&1
}

# 1. Healthy unit+daemon: no-op.
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
out="$(run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=ok' \
   && [ ! -f "$TMP/state/guardian-reinstall-pending-report.txt" ]; then
  ok "healthy is no-op"
else bad "healthy is no-op" "code=$code out=$out"; fi
rm -rf "$TMP"

# 2. Unit missing + daemon dead: reinstalls once, second is no-op.
setup
out="$(run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=reinstalled' \
   && grep -q 'WantedBy=multi-user.target' "$TMP/unitdir/muse-bridge.service" \
   && grep -q "EnvironmentFile=$TMP/env" "$TMP/unitdir/muse-bridge.service" \
   && [ -f "$TMP/state/guardian-reinstall-pending-report.txt" ] \
   && [ -f "$TMP/state/guardian-reinstall.log" ]; then
  ok "unit loss reinstalls system unit + log + pending marker"
else bad "unit loss reinstalls" "code=$code out=$out"; fi
out="$(run_reinstall)"; code=$?
enables="$(wc -l < "$TMP/enable-count")"
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=ok' \
   && [ "$enables" = 1 ]; then
  ok "second trigger is no-op (enable ran exactly once)"
else bad "second trigger no-op" "code=$code enables=$enables out=$out"; fi
rm -rf "$TMP"

# 3. Daemon alive without unit (hand-started): report-human, no write.
setup; touch "$TMP/daemon-alive"
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q 'verdict=report-human' \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ]; then
  ok "daemon alive without unit is report-human, nothing written"
else bad "daemon alive without unit" "code=$code out=$out"; fi
rm -rf "$TMP"

# 4. Enable failure: failed marker + circuit breaker, no retry.
setup; touch "$TMP/enable-fails"
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && [ -f "$TMP/state/guardian-reinstall-failed.txt" ]; then
  ok "enable failure writes failed marker"
else bad "enable failure marker" "code=$code out=$out"; fi
out="$(run_reinstall)"; code=$?
enables="$(wc -l < "$TMP/enable-count")"
if [ "$code" = 20 ] && [ "$enables" = 1 ]; then
  ok "circuit breaker: second trigger does not retry enable"
else bad "circuit breaker" "code=$code enables=$enables out=$out"; fi
rm -rf "$TMP"

# 5. guardianSource mismatch: verification fails, actual value logged.
setup; printf 'unknown\n' > "$TMP/guardian-source"
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && [ -f "$TMP/state/guardian-reinstall-failed.txt" ] \
   && grep -q 'guardianSource=unknown' "$TMP/state/guardian-reinstall.log"; then
  ok "guardianSource mismatch fails verification, actual logged"
else bad "guardianSource mismatch" "code=$code out=$out"; fi
rm -rf "$TMP"

# 6. Missing home env file: refuse, no unit written.
setup; rm "$TMP/env"
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && [ ! -f "$TMP/unitdir/muse-bridge.service" ]; then
  ok "missing home env refuses reinstall"
else bad "missing home env" "code=$code out=$out"; fi
rm -rf "$TMP"

# 7. Custom unit name (e.g. muc-daemon.service): derived from the
# unit file basename, never installs a second muse-bridge guardian.
setup
out="$(MB_UNIT_FILE="$TMP/unitdir/muc-daemon.service" \
  MB_SYSTEMCTL="$TMP/systemctl" MB_DAEMON_PING="$TMP/ping" \
  MB_DAEMON_STATUS_CMD="$TMP/status" MB_ENV_FILE="$TMP/env" \
  MB_STATE_DIR="$TMP/state" MB_HEARTBEAT_AGE_S=5 \
  MB_VERIFY_POLL_S=0 MB_VERIFY_TIMEOUT_S=2 \
  bash deploy/guardian-reinstall.sh 2>&1)"; code=$?
if [ "$code" = 0 ] && grep -q 'muc-daemon.service' "$TMP/enable-args" \
   && ! grep -q 'muse-bridge.service' "$TMP/enable-args" \
   && [ -f "$TMP/unitdir/muc-daemon.service" ] \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ]; then
  ok "custom unit name muc-daemon.service, no second guardian"
else bad "custom unit name" "code=$code out=$out args=$(cat "$TMP/enable-args" 2>/dev/null)"; fi
rm -rf "$TMP"

# 8. Oversized poll/timeout: env error before state dir creation.
setup
out="$(MB_UNIT_FILE="$TMP/unitdir/muse-bridge.service" MB_STATE_DIR="$TMP/newstate" \
  MB_VERIFY_POLL_S=999999999 MB_VERIFY_TIMEOUT_S=60 \
  bash deploy/guardian-reinstall.sh 2>&1)"; code=$?
if [ "$code" = 2 ] && [ ! -e "$TMP/newstate" ]; then
  ok "huge poll exit2 before state creation"
else bad "huge poll" "code=$code out=$out"; fi
out="$(MB_UNIT_FILE="$TMP/unitdir/muse-bridge.service" MB_STATE_DIR="$TMP/newstate" \
  MB_VERIFY_POLL_S=5 MB_VERIFY_TIMEOUT_S=999999999 \
  bash deploy/guardian-reinstall.sh 2>&1)"; code=$?
if [ "$code" = 2 ] && [ ! -e "$TMP/newstate" ]; then
  ok "huge timeout exit2 before state creation"
else bad "huge timeout" "code=$code out=$out"; fi
rm -rf "$TMP"

# 9. Bad NODE_BIN (directory): env error, no failed marker burned.
setup
out="$(MB_NODE_BIN="$TMP" run_reinstall)"; code=$?
if [ "$code" = 2 ] && printf '%s' "$out" | grep -q 'verdict=env-error' \
   && [ ! -f "$TMP/state/guardian-reinstall-failed.txt" ] \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ]; then
  ok "node directory exit2 no marker"
else bad "node directory" "code=$code out=$out"; fi
rm -rf "$TMP"

# 10. Wide env permissions tightened during reinstall, content kept.
setup; chmod 644 "$TMP/env"
out="$(run_reinstall)"; code=$?
if [ "$code" = 0 ] && [ -z "$(find "$TMP/env" -perm /077)" ] \
   && [ "$(cat "$TMP/env")" = "MB_TOPIC=fake" ]; then
  ok "env 644 tightened on reinstall"
else bad "env tighten" "code=$code out=$out"; fi
rm -rf "$TMP"

# 11. Poll longer than timeout: sleep capped at remaining time.
setup; printf 'unknown\n' > "$TMP/guardian-source"
_start="$(date +%s)"
out="$(MB_UNIT_FILE="$TMP/unitdir/muse-bridge.service" \
  MB_SYSTEMCTL="$TMP/systemctl" MB_DAEMON_PING="$TMP/ping" \
  MB_DAEMON_STATUS_CMD="$TMP/status" MB_ENV_FILE="$TMP/env" \
  MB_STATE_DIR="$TMP/state" MB_HEARTBEAT_AGE_S=5 \
  MB_VERIFY_POLL_S=30 MB_VERIFY_TIMEOUT_S=2 \
  bash deploy/guardian-reinstall.sh 2>&1)"; code=$?
_elapsed=$(( $(date +%s) - _start ))
if [ "$code" = 20 ] && [ "$_elapsed" -lt 15 ]; then
  ok "poll sleep capped at deadline (${_elapsed}s)"
else bad "poll sleep cap" "code=$code elapsed=${_elapsed} out=$out"; fi
rm -rf "$TMP"

echo "guardian-reinstall-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
