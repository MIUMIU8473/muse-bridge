#!/usr/bin/env bash
# guardian-reinstall.sh tests with fake systemctl/daemon (no real
# systemd touched). Covers: ok no-op, reinstall success + second
# trigger no-op, report-human states, enable failure circuit
# breaker, guardianSource mismatch verification failure, and
# batch-1 takeover (unit missing + manual supervisor): success
# with queue preserved + bounded gap + idempotent, enable/verify
# failure rollback to manual fallback, stop failure/timeout
# never enables (no double daemon).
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
# Per-unit state: daemon unit -> $TMP/active, *.timer ->
# $TMP/active-timer, enable records $TMP/enabled-<unit>.
for _a in "\$@"; do _unit="\$_a"; done
case "\$1" in
  is-active)
    case "\$_unit" in
      *.timer) [ -f "$TMP/active-timer" ] ;;
      *) [ -f "$TMP/active" ] ;;
    esac ;;
  is-enabled)
    if [ -f "$TMP/static-\$_unit" ]; then echo static; exit 0; fi
    if [ -f "$TMP/enabled-\$_unit" ]; then echo enabled; exit 0; fi
    echo disabled; exit 1 ;;
  daemon-reload) exit 0 ;;
  enable)
    echo x >> "$TMP/enable-count"; echo "\$@" >> "$TMP/enable-args"
    echo enable >> "$TMP/sequence"
    [ -f "$TMP/enable-fails" ] && exit 1
    touch "$TMP/enabled-\$_unit"
    case "\$_unit" in
      *.timer) touch "$TMP/active-timer" ;;
      muse-bridge.service|muc-daemon.service) touch "$TMP/active" ;;
    esac
    exit 0 ;;
  disable)
    echo disable >> "$TMP/sequence"; rm -f "$TMP/enabled-\$_unit"
    case "\$_unit" in
      *.timer) rm -f "$TMP/active-timer" ;;
      *) rm -f "$TMP/active" ;;
    esac
    exit 0 ;;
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
q="\$(cat "$TMP/queue-remaining" 2>/dev/null || echo 0)"
if [ -f "$TMP/active" ]; then
  gs="\$(cat "$TMP/guardian-source" 2>/dev/null || echo systemd-system)"
  sub=true; [ -f "$TMP/not-subscribed" ] && sub=false
  printf '{"ok":true,"supervised":true,"queueRemaining":%s,"health":{"connectedSince":"%s","brokerConnected":true,"subscribed":%s},"guardianSource":"%s"}\n' \
    "\$q" "\$(date -u +%Y-%m-%dT%H:%M:%SZ)" "\$sub" "\$gs"
elif [ -f "$TMP/daemon-alive" ]; then
  sup=false; [ -f "$TMP/manual-supervised" ] && sup=true
  printf '{"ok":true,"supervised":%s,"queueRemaining":%s,"health":{"connectedSince":"%s","brokerConnected":true,"subscribed":true},"guardianSource":"manual"}\n' \
    "\$sup" "\$q" "\$(date -u +%Y-%m-%dT%H:%M:%SZ)"
else exit 1; fi
EOF
  # Fake IPC stop + manual fallback starter (takeover paths).
  cat > "$TMP/stop" <<EOF
#!/bin/sh
echo stop >> "$TMP/sequence"; echo x >> "$TMP/stop-count"
[ -f "$TMP/stop-fails" ] && exit 1
[ -f "$TMP/stop-hangs" ] && exit 0
rm -f "$TMP/daemon-alive"; exit 0
EOF
  cat > "$TMP/fallback" <<EOF
#!/bin/sh
echo fallback >> "$TMP/sequence"; echo x >> "$TMP/fallback-count"
touch "$TMP/daemon-alive"; exit 0
EOF
  chmod +x "$TMP/systemctl" "$TMP/ping" "$TMP/status" "$TMP/stop" "$TMP/fallback"
}
run_reinstall() {
  MB_UNIT_FILE="$TMP/unitdir/muse-bridge.service" \
  MB_SYSTEMCTL="$TMP/systemctl" \
  MB_DAEMON_PING="$TMP/ping" \
  MB_DAEMON_STATUS_CMD="$TMP/status" \
  MB_DAEMON_STOP_CMD="$TMP/stop" \
  MB_SUPERVISOR_LOCK="$TMP/supervisor.lock" \
  MB_FALLBACK_START_CMD="$TMP/fallback" \
  MB_ENV_FILE="$TMP/env" \
  MB_STATE_DIR="$TMP/state" \
  MB_HEARTBEAT_AGE_S=5 \
  MB_PROXY_ENV="$TMP/proxy.env" \
  MB_PROXY_ENV_FILE="$TMP/proxy.env" \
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
   && grep -q "EnvironmentFile=-$TMP/proxy.env" "$TMP/unitdir/muse-bridge.service" \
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

# 3. Daemon alive without unit but unsupervised: report-human.
setup; touch "$TMP/daemon-alive"
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q 'verdict=report-human' \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ]; then
  ok "unsupervised daemon without unit is report-human, nothing written"
else bad "unsupervised daemon without unit" "code=$code out=$out"; fi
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

# 12. Takeover success (batch 1): unit missing + manual supervisor
# -> prepare, stop manual, enable --now, connected+subscribed
# verified; queue file untouched, queue counts + gap logged, no
# static proxy in rendered unit, no secret in log/output, second
# trigger idempotent (stop/enable exactly once, no double daemon).
setup; touch "$TMP/daemon-alive" "$TMP/manual-supervised"
printf '999999\n' > "$TMP/supervisor.lock"
printf '3\n' > "$TMP/queue-remaining"
printf '[{"id":"q1"}]\n' > "$TMP/outbox-queue.json"
printf 'MB_TOPIC=fake\nHTTPS_PROXY=http://user:proxy-secret-xyz@127.0.0.1:9\n' > "$TMP/env"
out="$(run_reinstall)"; code=$?
seq="$(tr '\n' ' ' < "$TMP/sequence" 2>/dev/null)"
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=reinstalled' \
   && [ "$seq" = "stop enable " ] \
   && [ -f "$TMP/unitdir/muse-bridge.service" ] \
   && ! grep -q 'HTTPS_PROXY=' "$TMP/unitdir/muse-bridge.service" \
   && [ "$(cat "$TMP/outbox-queue.json")" = '[{"id":"q1"}]' ] \
   && grep -q 'queue_before=3' "$TMP/state/guardian-reinstall.log" \
   && grep -q 'queue_after=3' "$TMP/state/guardian-reinstall.log" \
   && grep -q 'gap_s=' "$TMP/state/guardian-reinstall.log" \
   && grep -q 'reason=unit-missing-manual-supervisor' "$TMP/state/guardian-reinstall.log" \
   && ! grep -q 'proxy-secret-xyz' "$TMP/state/guardian-reinstall.log" \
   && ! printf '%s' "$out" | grep -q 'proxy-secret-xyz'; then
  ok "takeover: stop->enable, queue preserved, gap logged, no proxy leak"
else bad "takeover success" "code=$code seq=$seq out=$out log=$(cat "$TMP/state/guardian-reinstall.log" 2>/dev/null)"; fi
out="$(run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=ok' \
   && [ "$(wc -l < "$TMP/enable-count")" = 1 ] \
   && [ "$(wc -l < "$TMP/stop-count")" = 1 ]; then
  ok "takeover second trigger idempotent (stop/enable once)"
else bad "takeover idempotent" "code=$code out=$out"; fi
rm -rf "$TMP"

# 13. Takeover enable failure: rollback to manual fallback, unit
# file removed (pre-takeover state restored), marker + breaker.
setup; touch "$TMP/daemon-alive" "$TMP/manual-supervised" "$TMP/enable-fails"
out="$(run_reinstall)"; code=$?
seq="$(tr '\n' ' ' < "$TMP/sequence" 2>/dev/null)"
if [ "$code" = 20 ] && [ "$seq" = "stop enable disable fallback " ] \
   && [ -f "$TMP/daemon-alive" ] \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ] \
   && [ -f "$TMP/state/guardian-reinstall-failed.txt" ] \
   && grep -q 'rollback: manual fallback restarted' "$TMP/state/guardian-reinstall.log"; then
  ok "takeover enable failure rolls back to manual, not naked"
else bad "takeover enable rollback" "code=$code seq=$seq out=$out"; fi
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && [ "$(wc -l < "$TMP/enable-count")" = 1 ] \
   && [ "$(wc -l < "$TMP/fallback-count")" = 1 ]; then
  ok "takeover failure circuit breaker: no retry loop"
else bad "takeover breaker" "code=$code out=$out"; fi
rm -rf "$TMP"

# 14. Takeover verify failure (not subscribed): same rollback.
setup; touch "$TMP/daemon-alive" "$TMP/manual-supervised" "$TMP/not-subscribed"
out="$(run_reinstall)"; code=$?
if [ "$code" = 20 ] && [ -f "$TMP/daemon-alive" ] \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ] \
   && [ -f "$TMP/state/guardian-reinstall-failed.txt" ] \
   && grep -q 'subscribed=0' "$TMP/state/guardian-reinstall.log"; then
  ok "takeover not-subscribed fails closure, rolls back"
else bad "takeover verify rollback" "code=$code out=$out"; fi
rm -rf "$TMP"

# 15. Stop failure: manual untouched, unit NOT enabled, rendered
# unit removed, no fallback needed, marker written.
setup; touch "$TMP/daemon-alive" "$TMP/manual-supervised" "$TMP/stop-fails" "$TMP/stop-hangs"
out="$(MB_TAKEOVER_STOP_TIMEOUT_S=1 run_reinstall)"; code=$?
if [ "$code" = 20 ] && [ ! -f "$TMP/enable-count" ] \
   && [ -f "$TMP/daemon-alive" ] \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ] \
   && [ ! -f "$TMP/fallback-count" ] \
   && [ -f "$TMP/state/guardian-reinstall-failed.txt" ]; then
  ok "takeover stop failure: no enable, manual still owns daemon"
else bad "takeover stop failure" "code=$code out=$out"; fi
rm -rf "$TMP"

# 16. manual-fallback-start.js: env parsed as data, injected via
# child env (never argv), guardianSource forced manual, secret
# not in stdout.
setup
printf 'MB_TOPIC=fallback-secret-xyz\nMB_GUARDIAN_SOURCE=systemd-system\n# comment\nBAD LINE\n' > "$TMP/env"
cat > "$TMP/fake-daemon.js" <<EOF
require('fs').writeFileSync("$TMP/fallback-env.json", JSON.stringify(
  { argv: process.argv.slice(2), topic: process.env.MB_TOPIC,
    gs: process.env.MB_GUARDIAN_SOURCE,
    supervised: process.env.MB_SUPERVISED || null }));
EOF
out="$(MB_ENV_FILE="$TMP/env" MB_STATE_DIR="$TMP/state" \
  MB_DAEMON_JS="$TMP/fake-daemon.js" \
  node deploy/manual-fallback-start.js 2>&1)"; code=$?
for i in 1 2 3 4 5 6 7 8 9 10; do
  [ -f "$TMP/fallback-env.json" ] && break; sleep 0.2
done
if [ "$code" = 0 ] && [ -f "$TMP/fallback-env.json" ] \
   && grep -q '"gs":"manual"' "$TMP/fallback-env.json" \
   && grep -q '"topic":"fallback-secret-xyz"' "$TMP/fallback-env.json" \
   && grep -q '"argv":\["supervise"\]' "$TMP/fallback-env.json" \
   && ! printf '%s' "$out" | grep -q 'fallback-secret-xyz'; then
  ok "manual fallback starter: env via child env, source=manual, no leak"
else bad "manual fallback starter" "code=$code out=$out rec=$(cat "$TMP/fallback-env.json" 2>/dev/null)"; fi
rm -rf "$TMP"

# 17. Session-bound flag only in ENV_FILE (hook caller does not
# source it): whitelist-parsed as data, daemon dead + unit missing
# -> exit 40 verdict=session-bound, no unit, no failed marker.
# Malicious env lines are never executed.
setup
printf 'MB_TOPIC=fake\nMB_SESSION_BOUND=1\nEVIL=$(touch %s/pwned)\n' "$TMP" > "$TMP/env"
out="$(run_reinstall)"; code=$?
if [ "$code" = 40 ] && printf '%s' "$out" | grep -q 'verdict=session-bound' \
   && printf '%s' "$out" | grep -q 'session_bound=1' \
   && [ ! -f "$TMP/unitdir/muse-bridge.service" ] \
   && [ ! -f "$TMP/state/guardian-reinstall-failed.txt" ] \
   && [ ! -f "$TMP/pwned" ]; then
  ok "env-file MB_SESSION_BOUND=1 -> exit40 session-bound, not executed"
else bad "env-file session-bound" "code=$code out=$out"; fi
rm -rf "$TMP"

# 18. Untrusted flag value in ENV_FILE is ignored: reinstall runs.
setup; printf 'MB_TOPIC=fake\nMB_SESSION_BOUND=yes\n' > "$TMP/env"
out="$(run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=reinstalled'; then
  ok "env-file MB_SESSION_BOUND=yes untrusted, reinstall proceeds"
else bad "env-file flag yes" "code=$code out=$out"; fi
rm -rf "$TMP"

# 19. Explicit caller env wins over ENV_FILE (opt-out), and a
# healthy stock connection with flag=1 in file stays ok.
setup; printf 'MB_TOPIC=fake\nMB_SESSION_BOUND=1\n' > "$TMP/env"
out="$(MB_SESSION_BOUND=0 run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=reinstalled'; then
  ok "explicit MB_SESSION_BOUND=0 overrides env file"
else bad "explicit flag override" "code=$code out=$out"; fi
rm -rf "$TMP"
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
printf 'MB_TOPIC=fake\nMB_SESSION_BOUND=1\n' > "$TMP/env"
out="$(run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=ok'; then
  ok "healthy stock + env-file flag=1 stays ok"
else bad "healthy stock flag" "code=$code out=$out"; fi
rm -rf "$TMP"

# 20. Companion timer+service wiped, daemon healthy: restored from
# persistent sources on the ok path (2026-12-23 14:49 gap), timer
# active, oneshot service enabled but never --now; second trigger
# is a no-op (no extra enables).
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
mkdir -p "$TMP/persist"
printf '[Timer]\nOnUnitActiveSec=30s\n' > "$TMP/persist/muc-online-check.timer"
printf '[Service]\nType=oneshot\n' > "$TMP/persist/muc-online-check.service"
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muc-online-check.timer:$TMP/persist/muc-online-check.service" run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=ok' \
   && printf '%s' "$out" | grep -q 'companions=restored:' \
   && cmp -s "$TMP/persist/muc-online-check.timer" "$TMP/unitdir/muc-online-check.timer" \
   && cmp -s "$TMP/persist/muc-online-check.service" "$TMP/unitdir/muc-online-check.service" \
   && [ -f "$TMP/active-timer" ] && [ -f "$TMP/enabled-muc-online-check.service" ] \
   && grep -q 'enable --now muc-online-check.timer' "$TMP/enable-args" \
   && ! grep -q 'enable --now muc-online-check.service' "$TMP/enable-args"; then
  ok "companion timer+service restored on ok path, service not --now"
else bad "companion restore ok path" "code=$code out=$out args=$(cat "$TMP/enable-args" 2>/dev/null)"; fi
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muc-online-check.timer:$TMP/persist/muc-online-check.service" run_reinstall)"; code=$?
enables="$(wc -l < "$TMP/enable-count")"
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'companions=ok' \
   && [ "$enables" = 2 ]; then
  ok "companion second trigger no-op (enable ran exactly twice)"
else bad "companion second trigger" "code=$code enables=$enables out=$out"; fi
rm -rf "$TMP"

# 21. Companion files present but timer inactive: enable --now only.
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
mkdir -p "$TMP/persist"
printf '[Timer]\n' > "$TMP/persist/muc-online-check.timer"
cp "$TMP/persist/muc-online-check.timer" "$TMP/unitdir/muc-online-check.timer"
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muc-online-check.timer" run_reinstall)"; code=$?
if [ "$code" = 0 ] && [ -f "$TMP/active-timer" ] \
   && grep -q 'enable --now muc-online-check.timer' "$TMP/enable-args"; then
  ok "companion timer present-but-inactive re-enabled"
else bad "companion timer inactive" "code=$code out=$out"; fi
rm -rf "$TMP"

# 22. Companion source missing: report-human, daemon untouched, no
# failed marker burned (next trigger can retry companions).
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muc-online-check.timer" run_reinstall)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q 'verdict=report-human' \
   && [ -f "$TMP/active" ] \
   && [ ! -f "$TMP/state/guardian-reinstall-failed.txt" ]; then
  ok "companion source missing report-human, no marker"
else bad "companion source missing" "code=$code out=$out"; fi
rm -rf "$TMP"

# 23. Daemon unit + companions all wiped: one trigger restores all.
setup; mkdir -p "$TMP/persist"
printf '[Timer]\n' > "$TMP/persist/muc-online-check.timer"
printf '[Service]\nType=oneshot\n' > "$TMP/persist/muc-online-check.service"
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muc-online-check.timer:$TMP/persist/muc-online-check.service" run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'verdict=reinstalled' \
   && [ -f "$TMP/unitdir/muc-online-check.timer" ] \
   && [ -f "$TMP/active-timer" ] \
   && [ -f "$TMP/enabled-muc-online-check.service" ]; then
  ok "daemon+companions wiped: single trigger restores all"
else bad "daemon+companions wiped" "code=$code out=$out"; fi
rm -rf "$TMP"

# 24. Bad companion config (relative path / daemon name / dup):
# env error exit 2 before state creation.
setup
out="$(MB_COMPANION_UNIT_SOURCES="relative/muc-online-check.timer" MB_STATE_DIR="$TMP/newstate" run_reinstall)"; code=$?
# run_reinstall pins MB_STATE_DIR; check exit code only here.
if [ "$code" = 2 ]; then ok "companion relative path exit2"
else bad "companion relative path" "code=$code out=$out"; fi
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muse-bridge.service" run_reinstall)"; code=$?
if [ "$code" = 2 ]; then ok "companion daemon-name exit2"
else bad "companion daemon name" "code=$code out=$out"; fi
rm -rf "$TMP"

# 25. Companion service static (no [Install]): file restored,
# annotated companions_static, never claimed enabled, no enable call
# for it; verdict ok.
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
mkdir -p "$TMP/persist"; touch "$TMP/static-muc-online-check.service"
printf '[Service]\nType=oneshot\n' > "$TMP/persist/muc-online-check.service"
out="$(MB_COMPANION_UNIT_SOURCES="$TMP/persist/muc-online-check.service" MB_PROXY_ENV_FILE="$TMP/no-proxy.env" run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'companions_static=muc-online-check.service' \
   && printf '%s' "$out" | grep -q 'verdict=ok' \
   && [ -f "$TMP/unitdir/muc-online-check.service" ] \
   && ! grep -q 'muc-online-check.service' "$TMP/enable-args" 2>/dev/null; then
  ok "companion static service annotated, not claimed enabled"
else bad "companion static" "code=$code out=$out"; fi
rm -rf "$TMP"

# 26. Proxy age on ok path: fresh reports age + ok; stale over max
# is report-human (refresh failure no longer silent).
setup; touch "$TMP/unitdir/muse-bridge.service" "$TMP/active"
touch "$TMP/proxy.env"
out="$(MB_PROXY_ENV_FILE="$TMP/proxy.env" run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'proxy_age_s=' \
   && printf '%s' "$out" | grep -q 'verdict=ok'; then
  ok "proxy fresh age reported, verdict ok"
else bad "proxy fresh" "code=$code out=$out"; fi
touch -d '2 hours ago' "$TMP/proxy.env"
out="$(unset HTTPS_PROXY https_proxy; MB_PROXY_ENV_FILE="$TMP/proxy.env" MB_PROXY_MAX_AGE_S=900 run_reinstall)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q 'verdict=report-human'; then
  ok "proxy stale over max report-human"
else bad "proxy stale" "code=$code out=$out"; fi
# Stale mtime but this wake's refresh verdict=unchanged (candidate
# identical, mtime kept by design): age is time since rotation,
# not refresh failure -- no false report-human.
printf 'HTTPS_PROXY=http://127.0.0.1:18080\n' > "$TMP/proxy.env"
touch -d '2 hours ago' "$TMP/proxy.env"
out="$(unset NODE_USE_ENV_PROXY; MB_PROXY_ENV="$TMP/proxy.env" \
  MB_PROXY_ENV_FILE="$TMP/proxy.env" MB_PROXY_MAX_AGE_S=900 \
  HTTPS_PROXY="http://127.0.0.1:18080" run_reinstall)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q 'proxy_refresh=unchanged' \
   && printf '%s' "$out" | grep -q 'verdict=ok'; then
  ok "proxy stale mtime + refresh unchanged verdict ok"
else bad "proxy unchanged stale" "code=$code out=$out"; fi
rm -rf "$TMP"

echo "guardian-reinstall-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
