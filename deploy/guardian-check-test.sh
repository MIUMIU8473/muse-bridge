#!/usr/bin/env bash
# Four-combination test for guardian-check.sh using fakes.
set -u
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
touch "$TMP/unit.service"
printf '#!/bin/sh\nexit 0\n' > "$TMP/systemctl-ok"
printf '#!/bin/sh\nexit 3\n' > "$TMP/systemctl-bad"
chmod +x "$TMP/systemctl-ok" "$TMP/systemctl-bad"
pass=0; fail=0
run() { # name unit systemctl ping want_exit want_verdict
  out="$(MB_UNIT_FILE="$2" MB_SYSTEMCTL="$3" MB_DAEMON_PING="$4" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
  if [ "$code" = "$5" ] && printf '%s' "$out" | grep -q "verdict=$6"; then
    echo "ok - $1"; pass=$((pass+1))
  else echo "FAIL - $1 code=$code out=$out"; fail=$((fail+1)); fi
}
run "active+daemon ok"        "$TMP/unit.service" "$TMP/systemctl-ok"  "true"  0  ok
run "unit missing+daemon dead" "$TMP/nope.service" "$TMP/systemctl-bad" "false" 10 reinstall-needed
run "unit inactive+daemon dead" "$TMP/unit.service" "$TMP/systemctl-bad" "false" 10 reinstall-needed
run "active+daemon dead"      "$TMP/unit.service" "$TMP/systemctl-ok"  "false" 20 report-human
run "unit missing+daemon alive" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 20 report-human
out="$(MB_UNIT_FILE="$TMP/unit.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S=121 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q "verdict=report-human"; then echo "ok - stale heartbeat false-alive"; pass=$((pass+1)); else echo "FAIL - stale heartbeat code=$code out=$out"; fail=$((fail+1)); fi
echo "guardian-check-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
