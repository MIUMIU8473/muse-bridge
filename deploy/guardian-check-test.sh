#!/usr/bin/env bash
# Four-combination test for guardian-check.sh using fakes.
set -u
cd "$(dirname "$0")/.."
REPO_ROOT="$PWD"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
touch "$TMP/unit.service"
printf '#!/bin/sh\nexit 0\n' > "$TMP/systemctl-ok"
printf '#!/bin/sh\nexit 3\n' > "$TMP/systemctl-bad"
chmod +x "$TMP/systemctl-ok" "$TMP/systemctl-bad"
pass=0; fail=0
run() { # name unit systemctl ping want_exit want_verdict
  out="$(MB_UNIT_FILE="$2" MB_SYSTEMCTL="$3" MB_DAEMON_PING="$4" MB_DAEMON_STATUS_CMD="${STATUS_CMD:-false}" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
  if [ "$code" = "$5" ] && printf '%s' "$out" | grep -q "verdict=$6"; then
    echo "ok - $1"; pass=$((pass+1))
  else echo "FAIL - $1 code=$code out=$out"; fail=$((fail+1)); fi
}
run "active+daemon ok"        "$TMP/unit.service" "$TMP/systemctl-ok"  "true"  0  ok
run "unit missing+daemon dead" "$TMP/nope.service" "$TMP/systemctl-bad" "false" 10 reinstall-needed
run "unit inactive+daemon dead" "$TMP/unit.service" "$TMP/systemctl-bad" "false" 10 reinstall-needed
run "active+daemon dead"      "$TMP/unit.service" "$TMP/systemctl-ok"  "false" 20 report-human
run "unit missing+daemon alive, status unreadable" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 20 report-human
# Takeover discrimination (batch 1): unit missing + daemon alive +
# supervised manual supervisor => takeover-needed exit 30; another
# OS guardian / unsupervised / unit-present-inactive stay 20.
mkstatus() { # supervised guardianSource
  printf '#!/bin/sh\necho %s\n' "'{\"ok\":true,\"supervised\":$1,\"guardianSource\":$2,\"queueRemaining\":3}'" > "$TMP/status"
  chmod +x "$TMP/status"; STATUS_CMD="$TMP/status"
}
mkstatus true '"manual"'
run "takeover: manual supervisor" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 30 takeover-needed
mkstatus true '"systemd-system"'
run "takeover: systemd-system claim, unit gone (env residue)" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 30 takeover-needed
mkstatus true 'null'
run "takeover: guardianSource null" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 30 takeover-needed
mkstatus true '"systemd-user"'
run "no takeover: systemd-user guardian owns daemon" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 20 report-human
mkstatus true '"launchd"'
run "no takeover: launchd guardian owns daemon" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 20 report-human
mkstatus true '"bogus"'
run "no takeover: invalid guardianSource" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 20 report-human
mkstatus false '"manual"'
run "no takeover: unsupervised daemon" "$TMP/nope.service" "$TMP/systemctl-bad" "true" 20 report-human
mkstatus true '"manual"'
run "no takeover: unit present inactive + daemon alive" "$TMP/unit.service" "$TMP/systemctl-bad" "true" 20 report-human
out="$(MB_UNIT_FILE="$TMP/nope.service" MB_SYSTEMCTL="$TMP/systemctl-bad" MB_DAEMON_PING="true" MB_DAEMON_STATUS_CMD="$TMP/status" MB_HEARTBEAT_AGE_S=121 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q "verdict=report-human"; then echo "ok - no takeover: stale heartbeat false-alive"; pass=$((pass+1)); else echo "FAIL - stale hb takeover code=$code out=$out"; fail=$((fail+1)); fi
# Session-bound (CONNECT probe: exec reachable + unit auth, same
# hash + target class): MB_SESSION_BOUND=1 blocks auto-takeover
# and unit reinstall with exit 40; any other value is untrusted
# and changes nothing; a healthy stock connection stays ok.
mkstatus true '"manual"'
out="$(MB_SESSION_BOUND=1 MB_UNIT_FILE="$TMP/nope.service" MB_SYSTEMCTL="$TMP/systemctl-bad" MB_DAEMON_PING="true" MB_DAEMON_STATUS_CMD="$TMP/status" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 40 ] && printf '%s' "$out" | grep -q "verdict=session-bound"; then echo "ok - session-bound blocks takeover"; pass=$((pass+1)); else echo "FAIL - session-bound takeover code=$code out=$out"; fail=$((fail+1)); fi
out="$(MB_SESSION_BOUND=1 MB_UNIT_FILE="$TMP/nope.service" MB_SYSTEMCTL="$TMP/systemctl-bad" MB_DAEMON_PING="false" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 40 ] && printf '%s' "$out" | grep -q "verdict=session-bound"; then echo "ok - session-bound blocks reinstall"; pass=$((pass+1)); else echo "FAIL - session-bound reinstall code=$code out=$out"; fail=$((fail+1)); fi
out="$(MB_SESSION_BOUND=yes MB_UNIT_FILE="$TMP/nope.service" MB_SYSTEMCTL="$TMP/systemctl-bad" MB_DAEMON_PING="true" MB_DAEMON_STATUS_CMD="$TMP/status" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 30 ] && printf '%s' "$out" | grep -q "verdict=takeover-needed"; then echo "ok - session-bound untrusted value ignored"; pass=$((pass+1)); else echo "FAIL - session-bound untrusted code=$code out=$out"; fail=$((fail+1)); fi
out="$(MB_SESSION_BOUND=1 MB_UNIT_FILE="$TMP/unit.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q "verdict=ok"; then echo "ok - session-bound healthy stays ok"; pass=$((pass+1)); else echo "FAIL - session-bound healthy code=$code out=$out"; fail=$((fail+1)); fi
unset STATUS_CMD
out="$(MB_UNIT_FILE="$TMP/unit.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S=121 ./deploy/guardian-check.sh)"; code=$?
if [ "$code" = 20 ] && printf '%s' "$out" | grep -q "verdict=report-human"; then echo "ok - stale heartbeat false-alive"; pass=$((pass+1)); else echo "FAIL - stale heartbeat code=$code out=$out"; fail=$((fail+1)); fi
run_age() { # name age want_exit want_verdict
  out="$(MB_UNIT_FILE="$TMP/unit.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S="$2" ./deploy/guardian-check.sh 2>"$TMP/stderr")"; code=$?
  if [ "$code" = "$3" ] && printf '%s' "$out" | grep -q "verdict=$4" && [ ! -s "$TMP/stderr" ]; then
    echo "ok - $1"; pass=$((pass+1))
  else echo "FAIL - $1 code=$code out=$out stderr=$(cat "$TMP/stderr")"; fail=$((fail+1)); fi
}
run_age "heartbeat non-numeric"   "abc"                  20 report-human
run_age "heartbeat negative"      "-999"                 20 report-human
run_age "heartbeat empty"         ""                     20 report-human
run_age "heartbeat float"         "1.5"                  20 report-human
run_age "heartbeat spaces"        " 5 "                  20 report-human
run_age "heartbeat huge"          "99999999999999999999" 20 report-human
run_age "heartbeat newline"       "$(printf '5\nverdict=ok')" 20 report-human
run_age "heartbeat plus fresh"    "+5"                   0  ok
run_age "heartbeat leading zeros" "007"                  0  ok
run_age "heartbeat zero"          "0"                    0  ok
run_age "heartbeat 119 fresh"     "119"                  0  ok
run_age "heartbeat 120 stale"     "120"                  20 report-human
run_age "heartbeat octal 008"     "008"                  0  ok
run_age "heartbeat octal 009"     "009"                  0  ok
run_age "heartbeat octal +008"    "+008"                 0  ok
# cwd=/ must not break the default ping (relative-path regression):
# fake node in PATH succeeds only if handed an absolute daemon path.
mkdir -p "$TMP/bin"
printf '#!/bin/sh\ncase "$1" in /*/client/daemon.js) [ "$2" = ping ] ;; *) exit 1 ;; esac\n' > "$TMP/bin/node"
chmod +x "$TMP/bin/node"
out="$(cd / && PATH="$TMP/bin:$PATH" MB_UNIT_FILE="$TMP/unit.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_HEARTBEAT_AGE_S=5 "$REPO_ROOT/deploy/guardian-check.sh")"; code=$?
if [ "$code" = 0 ] && printf '%s' "$out" | grep -q "verdict=ok"; then
  echo "ok - default ping absolute from cwd=/"; pass=$((pass+1))
else echo "FAIL - default ping cwd=/ code=$code out=$out"; fail=$((fail+1)); fi
# Unit name shape: option-injection / slash names are env errors
# (exit 2, no verdict); @instance names pass; UNIT_FILE directory too.
run_name() { # name unit_name want_exit
  out="$(MB_UNIT_FILE="$TMP/unit.service" MB_UNIT_NAME="$2" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh 2>/dev/null)"; code=$?
  if [ "$code" = "$3" ]; then echo "ok - $1"; pass=$((pass+1));
  else echo "FAIL - $1 code=$code out=$out"; fail=$((fail+1)); fi
}
run_name "unit name option injection" "--all.service" 2
run_name "unit name slash" "a/b.service" 2
run_name "unit name no suffix" "muse-bridge" 2
run_name "unit name empty instance" "muse-bridge@.service" 2
run_name "unit name instance ok" "muse-bridge@taotao.service" 0
run_name "unit name muc-daemon ok" "muc-daemon.service" 0
mkdir -p "$TMP/unitdir.service"
out="$(MB_UNIT_FILE="$TMP/unitdir.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh 2>/dev/null)"; code=$?
if [ "$code" = 2 ]; then echo "ok - unit file directory exit2"; pass=$((pass+1));
else echo "FAIL - unit file directory code=$code out=$out"; fail=$((fail+1)); fi
# lock_holder evidence: same discrimination as daemon.js
# (dead pid stale; same-name supervise with wrong start ticks
# reused; matching ticks live; garbage unreadable; absent none).
run_lock() { # name lock_content want_holder
  if [ "$2" = ABSENT ]; then rm -f "$TMP/sup.lock";
  else printf '%s' "$2" > "$TMP/sup.lock"; fi
  out="$(MB_SUPERVISOR_LOCK="$TMP/sup.lock" MB_UNIT_FILE="$TMP/unit.service" MB_SYSTEMCTL="$TMP/systemctl-ok" MB_DAEMON_PING="true" MB_HEARTBEAT_AGE_S=5 ./deploy/guardian-check.sh)"; code=$?
  if [ "$code" = 0 ] && printf '%s' "$out" | grep -q "lock_holder=$3"; then
    echo "ok - $1"; pass=$((pass+1))
  else echo "FAIL - $1 code=$code out=$out"; fail=$((fail+1)); fi
}
run_lock "lock absent" ABSENT none
run_lock "lock dead pid" "999999" stale
run_lock "lock garbage" "abc" unreadable
run_lock "lock pid zero" "0" unreadable
run_lock "lock pid zero with ticks" "0:1" unreadable
run_lock "lock pid all zeros" "00:123" unreadable
run_lock "lock non-supervise pid" "$$" stale
printf 'setTimeout(()=>{},30000);\n' > "$TMP/daemon.js"
node "$TMP/daemon.js" supervise & FAKE_PID=$!
sleep 0.3
FAKE_TICKS="$(sed 's/^.*) //' "/proc/$FAKE_PID/stat" | awk '{print $20}')"
run_lock "lock live supervise matching ticks" "$FAKE_PID:$FAKE_TICKS" live
run_lock "lock reused pid wrong ticks" "$FAKE_PID:1" reused
run_lock "lock legacy pid-only live supervise" "$FAKE_PID" live
kill "$FAKE_PID" 2>/dev/null
echo "guardian-check-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
