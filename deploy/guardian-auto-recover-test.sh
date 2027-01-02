#!/usr/bin/env bash
# Tests for guardian-auto-recover.sh (定版 2026-12-29 acceptance):
# ① healthy refreshes proxy only, never restarts;
# ② unhealthy over threshold refreshes then restarts exactly once,
#    immediate re-wake is cooldown-gated (no restart loop);
# ③ probe failure keeps the old proxy.env (real proxy-env-refresh
#    against a dead candidate), restart still happens once.
# Plus: transient disconnect watches without restarting, the
# single-instance lock, and args refused. Stubs count invocations
# in files; MB_NOW_S pins the clock.
set -u
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0
ok() { if [ "$2" = 0 ]; then echo "ok - $1"; pass=$((pass+1));
  else echo "FAIL - $1"; fail=$((fail+1)); fi; }
NOW=1798500000

# write_state <hb_age_s> <conn> <sub> <disc_age_s|-1>
write_state() {
  MB_TMP="$TMP" MB_NOW_S="$NOW" HB="$1" CONN="$2" SUB="$3" DISC="$4" \
  node -e 'const fs=require("fs");
    const now=Number(process.env.MB_NOW_S)*1000;
    const iso=ms=>new Date(ms).toISOString();
    const h={brokerConnected:process.env.CONN==="1",
      subscribed:process.env.SUB==="1",
      updatedAt:iso(now-Number(process.env.HB)*1000),
      disconnectedSince:Number(process.env.DISC)>=0
        ?iso(now-Number(process.env.DISC)*1000):null};
    fs.writeFileSync(process.env.MB_TMP+"/state.json",
      JSON.stringify({health:h,updatedAt:h.updatedAt,
      supervisorPid:111,childPid:222}));'
}
echo '{"items":[1,2]}' > "$TMP/queue.json"
# Queue file stale by default: flush not active, no deferral.
touch -d "@$((NOW-3600))" "$TMP/queue.json"
# Fake live supervisor for the lock-holder check (slice C: the
# lock is liveness evidence from the first wake on).
bash -c 'exec -a "node daemon.js supervise" sleep 600' >/dev/null 2>&1 &
SUP_PID=$!; export SUP_PID
printf '%s\n' "$SUP_PID" > "$TMP/sup.lock"
cat > "$TMP/refresh-stub.sh" <<EOF
#!/usr/bin/env bash
echo x >> "$TMP/refresh.count"
echo "verdict=unchanged"
EOF
cat > "$TMP/restart-stub.sh" <<EOF
#!/usr/bin/env bash
echo x >> "$TMP/restart.count"
if [ -e /proc/self/fd/9 ]; then echo open >> "$TMP/restart-fd9.count";
else echo closed >> "$TMP/restart-fd9.count"; fi
touch "$TMP/alive"
printf '%s\n' "\${SUP_PID:-}" > "$TMP/sup.lock"
# Simulate the daemon coming back healthy after the restart:
# connectedSince at the restart instant, updatedAt strictly
# after it (recovered proof, slice A).
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now).toISOString();
  const t=new Date(now+1000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,subscribedSince:cs,
    disconnectedSince:null},updatedAt:t,
    supervisorPid:333,childPid:444}));'
EOF
run() {
  MB_SUPERVISOR_STATE="$TMP/state.json" MB_QUEUE_FILE="$TMP/queue.json" \
  MB_RECOVER_STATE="$TMP/recover.state" MB_RECOVER_LOCK="$TMP/recover.lock" \
  MB_PROXY_REFRESH_CMD="${REFRESH_OVERRIDE:-bash $TMP/refresh-stub.sh}" \
  MB_RESTART_CMD="bash $TMP/restart-stub.sh" \
  MB_NOW_S="$NOW" MB_VERIFY_TIMEOUT_S=0 MB_VERIFY_POLL_S=1 \
  MB_SUPERVISOR_LOCK="$TMP/sup.lock" MB_MONO_MS="${MONO:-1000000}" \
  MB_DAEMON_ALIVE_CMD="${ALIVE_OVERRIDE:-${MB_DAEMON_ALIVE_CMD:-}}" \
  bash deploy/guardian-auto-recover.sh
}
count_of() { if [ -f "$1" ]; then wc -l < "$1" | tr -d ' '; else echo 0; fi; }

# ① healthy: refresh only.
write_state 10 1 1 -1
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=healthy ' \
  && printf '%s' "$out" | grep -q 'conn=1 sub=1 queue=2' \
  && [ "$(count_of "$TMP/refresh.count")" = 1 ] \
  && [ "$(count_of "$TMP/restart.count")" = 0 ]
ok "healthy refreshes proxy only, no restart" $?

# Transient disconnect under threshold: watch, no restart.
write_state 5 0 0 30
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=watching ' \
  && [ "$(count_of "$TMP/restart.count")" = 0 ]
ok "transient disconnect watches, no restart" $?

# ② over threshold (disconnected 400s > 300 default): refresh + one restart,
# read-back recovered with recoveries=1.
write_state 5 0 0 400
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && printf '%s' "$out" | grep -q 'conn=1 sub=1 queue=2' \
  && printf '%s' "$out" | grep -q 'recoveries=1' \
  && [ "$(count_of "$TMP/restart.count")" = 1 ] \
  && [ "$(cat "$TMP/restart-fd9.count")" = closed ]
ok "over threshold recovers once, restart cmd gets no flock fd9" $?

# Immediate re-wake while unhealthy again: cooldown, no 2nd restart.
write_state 5 0 0 400
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=cooldown ' \
  && printf '%s' "$out" | grep -q 'remaining_s=300' \
  && [ "$(count_of "$TMP/restart.count")" = 1 ]
ok "cooldown gates the next recovery" $?

# Stale heartbeat alone is over threshold too (false-alive).
rm -f "$TMP/recover.state"
write_state 600 1 1 -1
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = 2 ]
ok "stale heartbeat recovers despite conn/sub flags" $?

# ③ probe failure keeps old proxy.env: real refresh script, dead
# candidate proxy, unhealthy daemon. Old file byte-identical,
# verdict names probe-failed, restart still exactly once.
rm -f "$TMP/recover.state"
printf 'HTTPS_PROXY=http://127.0.0.1:18080\n' > "$TMP/proxy.env"
cp "$TMP/proxy.env" "$TMP/proxy.before"
write_state 5 0 0 400
out="$(MB_SUPERVISOR_STATE="$TMP/state.json" \
  MB_QUEUE_FILE="$TMP/queue.json" \
  MB_RECOVER_STATE="$TMP/recover.state" \
  MB_RECOVER_LOCK="$TMP/recover.lock" \
  MB_PROXY_ENV="$TMP/proxy.env" \
  HTTPS_PROXY="http://127.0.0.1:9" https_proxy="" \
  MB_RESTART_CMD="bash $TMP/restart-stub.sh" \
  MB_NOW_S="$NOW" MB_VERIFY_TIMEOUT_S=0 MB_VERIFY_POLL_S=1 \
  bash deploy/guardian-auto-recover.sh)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q 'proxy=probe-failed' \
  && cmp -s "$TMP/proxy.env" "$TMP/proxy.before" \
  && [ "$(count_of "$TMP/restart.count")" = 3 ] \
  && ! printf '%s' "$out" | grep -q '127.0.0.1'
ok "probe failure keeps old proxy.env, value never printed" $?

# Single-instance lock: a held flock verdicts locked, no refresh.
write_state 10 1 1 -1
before="$(count_of "$TMP/refresh.count")"
( flock -x "$TMP/recover.lock" sleep 3 ) &
FLOCK_PID=$!
sleep 1
out="$(run)"; code=$?
wait "$FLOCK_PID"
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=locked ' \
  && [ "$(count_of "$TMP/refresh.count")" = "$before" ]
ok "concurrent wake is locked out" $?

# Daemon-down bypass: fresh healthy state but process gone ->
# recover, never healthy (Mua 2026-12-30 06:03).
rm -f "$TMP/recover.state"
write_state 10 1 1 -1
rm -f "$TMP/alive"
out="$(MB_DAEMON_ALIVE_CMD="test -f $TMP/alive" run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && printf '%s' "$out" | grep -q 'daemon_down=1' \
  && [ "$(count_of "$TMP/restart.count")" = 4 ]
ok "daemon down overrides fresh healthy state" $?

# Daemon down also bypasses cooldown: immediate re-wake recovers.
write_state 5 0 0 400
rm -f "$TMP/alive"
out="$(MB_DAEMON_ALIVE_CMD="test -f $TMP/alive" run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = 5 ]
ok "daemon down bypasses cooldown" $?

# Alive check passing keeps cooldown gating (no restart loop).
write_state 5 0 0 400
out="$(MB_DAEMON_ALIVE_CMD=true run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=cooldown ' \
  && [ "$(count_of "$TMP/restart.count")" = 5 ]
ok "daemon alive keeps cooldown gate" $?

# Disconnect 180s: under the raised 300s threshold (the old
# 120s restarted into the daemon's own reconnect ladder and
# dropped in-flight acks) -> watching, no restart.
rm -f "$TMP/recover.state"
write_state 5 0 0 180
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=watching ' \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ]
ok "disconnect 180s watches under raised threshold" $?

# Heartbeat unknown (state missing): watch, never restart on
# first sighting.
rm -f "$TMP/recover.state" "$TMP/state.json"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=watching ' \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ] \
  && grep -q "^unknown_since=$NOW" "$TMP/recover.state"
ok "heartbeat unknown watches, first-seen persisted" $?

# Heartbeat unknown persisting past 300s: recover.
printf 'last=0\ncount=0\nunknown_since=%s\n' "$((NOW-400))" \
  > "$TMP/recover.state"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "heartbeat unknown over 300s recovers" $?

# Queue/flush deferral: over threshold but queue non-empty and
# freshly written (flush active) -> deferred, no restart, no
# cooldown consumed.
rm -f "$TMP/recover.state"
write_state 5 0 0 400
touch -d "@$((NOW-10))" "$TMP/queue.json"
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=deferred-queue ' \
  && printf '%s' "$out" | grep -q 'queue=2' \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ] \
  && [ ! -f "$TMP/recover.state" ]
ok "active queue defers restart, cooldown untouched" $?

# Deferral is bounded: disconnect past twice the threshold
# restarts despite the active queue.
write_state 5 0 0 700
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "disconnect over 2x threshold overrides queue deferral" $?

# Vanished process bypasses queue deferral too.
rm -f "$TMP/recover.state"
write_state 10 1 1 -1
before="$(count_of "$TMP/restart.count")"
rm -f "$TMP/alive"
out="$(MB_DAEMON_ALIVE_CMD="test -f $TMP/alive" run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "daemon down bypasses queue deferral" $?
touch -d "@$((NOW-3600))" "$TMP/queue.json"

# ① sustained healthy resets the recovery count/cooldown
# anchor (slice B, Rust 定版 2027-01-02): healthy must hold
# >=120s on the monotonic clock under one connectedSince +
# child pid with a live supervisor lock before clearing.
# write_healthy_abs <connected_since_epoch_s> <child_pid>
write_healthy_abs() {
  MB_TMP="$TMP" MB_NOW_S="$NOW" CS="$1" CHILD="$2" node -e '
    const fs=require("fs");
    const now=Number(process.env.MB_NOW_S)*1000;
    const iso=ms=>new Date(ms).toISOString();
    const cs=iso(Number(process.env.CS)*1000);
    fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
      {health:{brokerConnected:true,subscribed:true,
      updatedAt:iso(now-10000),connectedSince:cs,
      disconnectedSince:null},updatedAt:iso(now-10000),
      supervisorPid:111,childPid:Number(process.env.CHILD)}));'
}
printf '%s\n' "$SUP_PID" > "$TMP/sup.lock"
CS0=$((NOW-600))
printf 'last=%s\ncount=3\nunknown_since=0\n' "$((NOW-10))" \
  > "$TMP/recover.state"
write_healthy_abs "$CS0" 222
before="$(count_of "$TMP/restart.count")"
MONO=1000000; out="$(run)"; code=$?
MONO=1119000; out2="$(run)"
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=healthy ' \
  && printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$' \
  && printf '%s' "$out2" | grep -q 'healthy_sustained_s=119 ' \
  && printf '%s' "$out2" | grep -q 'recoveries=3$' \
  && grep -q '^count=3$' "$TMP/recover.state"
ok "healthy under 120s does not clear recovery count" $?
MONO=1120000; out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q 'healthy_sustained_s=120 ' \
  && printf '%s' "$out" | grep -q 'recoveries=0$' \
  && grep -q '^count=0$' "$TMP/recover.state" \
  && grep -q '^last=0$' "$TMP/recover.state" \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ]
ok "healthy sustained 120s resets count and cooldown anchor" $?

# Right after that reset, an over-threshold disconnect recovers
# immediately (the cleared cooldown must not gate it).
write_state 5 0 0 400
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && printf '%s' "$out" | grep -q 'recoveries=1$' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "recovery right after healthy reset is not cooldown-gated" $?

# Watching (alive-unhealthy under threshold) does not clear
# the count: preset count=3, transient disconnect 30s.
printf 'last=%s\ncount=3\nunknown_since=0\n' "$((NOW-10))" \
  > "$TMP/recover.state"
write_state 5 0 0 30
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=watching ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$' \
  && grep -q '^count=3$' "$TMP/recover.state" \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ]
ok "watching keeps recovery count, no reset" $?

# --- Recovered proof negatives (slice A, Rust 定版 2027-01-02) ---
run_with_restart() {
  MB_SUPERVISOR_STATE="$TMP/state.json" MB_QUEUE_FILE="$TMP/queue.json" \
  MB_RECOVER_STATE="$TMP/recover.state" MB_RECOVER_LOCK="$TMP/recover.lock" \
  MB_PROXY_REFRESH_CMD="bash $TMP/refresh-stub.sh" \
  MB_RESTART_CMD="bash $1" \
  MB_NOW_S="$NOW" MB_VERIFY_TIMEOUT_S=0 MB_VERIFY_POLL_S=1 \
  MB_SUPERVISOR_LOCK="$TMP/sup.lock" \
  bash deploy/guardian-auto-recover.sh
}
# Restart command fails but leaves a fresh healthy-looking state:
# never recovered, reason=restart-code, attempt consumes cooldown.
cat > "$TMP/restart-fail.sh" <<EOF
#!/usr/bin/env bash
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now).toISOString();
  const t=new Date(now+1000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,disconnectedSince:null},updatedAt:t}));'
exit 1
EOF
rm -f "$TMP/recover.state"; write_state 5 0 0 400
out="$(run_with_restart "$TMP/restart-fail.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q '^verdict=recovery-failed ' \
  && printf '%s' "$out" | grep -q 'reason=restart-code' \
  && grep -q '^count=1$' "$TMP/recover.state"
ok "failed restart with fresh state is not recovered" $?

# Restart does nothing; old state still fresh/healthy-looking but
# written before the restart: reason=stale-state.
cat > "$TMP/restart-noop.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
rm -f "$TMP/recover.state"; write_state 10 1 1 400
out="$(run_with_restart "$TMP/restart-noop.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q 'reason=stale-state'
ok "noop restart with pre-restart state is not recovered" $?

# State rewritten after restart but the broker connection predates
# it (old daemon still holding the connection):
# reason=connected-before-restart.
cat > "$TMP/restart-oldconn.sh" <<EOF
#!/usr/bin/env bash
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now-100000).toISOString();
  const t=new Date(now+1000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,disconnectedSince:null},updatedAt:t}));'
EOF
rm -f "$TMP/recover.state"; write_state 5 0 0 400
out="$(run_with_restart "$TMP/restart-oldconn.sh")"; code=$?
[ "$code" = 20 ] \
  && printf '%s' "$out" | grep -q 'reason=connected-before-restart'
ok "pre-restart connection is not recovered proof" $?

# No updatedAt/connectedSince at all, only a fresh file mtime:
# mtime never satisfies the proof.
cat > "$TMP/restart-mtime.sh" <<EOF
#!/usr/bin/env bash
printf '%s' '{"health":{"brokerConnected":true,"subscribed":true,"disconnectedSince":null}}' > "$TMP/state.json"
EOF
rm -f "$TMP/recover.state"; write_state 5 0 0 400
out="$(run_with_restart "$TMP/restart-mtime.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q 'reason=stale-state'
ok "fresh mtime without timestamps is not recovered proof" $?

# Liveness check still reports down at verify time, even with a
# fresh post-restart state: reason=daemon-down.
rm -f "$TMP/recover.state" "$TMP/alive"; write_state 10 1 1 -1
out="$(MB_DAEMON_ALIVE_CMD=false run)"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q 'reason=daemon-down'
ok "still-down at verify is not recovered" $?

# Future timestamps: updatedAt far past now+skew must not clamp
# to fresh; reason=future-timestamp.
cat > "$TMP/restart-future.sh" <<EOF
#!/usr/bin/env bash
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now).toISOString();
  const t=new Date(now+3600000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,disconnectedSince:null},updatedAt:t,
    supervisorPid:333,childPid:444}));'
EOF
rm -f "$TMP/recover.state"; write_state 5 0 0 400
out="$(run_with_restart "$TMP/restart-future.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q 'reason=future-timestamp'
ok "future updatedAt is not recovered proof" $?

# Same process reconnected on its own after a failed restart:
# post-restart timestamps but identical supervisor/child pids;
# reason=same-process.
cat > "$TMP/restart-sameproc.sh" <<EOF
#!/usr/bin/env bash
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now).toISOString();
  const t=new Date(now+1000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,disconnectedSince:null},updatedAt:t,
    supervisorPid:111,childPid:222}));'
EOF
rm -f "$TMP/recover.state"; write_state 5 0 0 400
out="$(run_with_restart "$TMP/restart-sameproc.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q 'reason=same-process'
ok "same process reconnect is not recovered proof" $?

# Same child pid under a changed supervisor pid is still the
# same daemon process: reason=same-process.
cat > "$TMP/restart-samechild.sh" <<EOF
#!/usr/bin/env bash
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now).toISOString();
  const t=new Date(now+1000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,disconnectedSince:null},updatedAt:t,
    supervisorPid:999,childPid:222}));'
EOF
rm -f "$TMP/recover.state"; write_state 5 0 0 400
out="$(run_with_restart "$TMP/restart-samechild.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q 'reason=same-process'
ok "same child under new supervisor is not recovered proof" $?

# --- Sustained-healthy negatives (slice B, go review) ---
preset_count() {
  printf 'last=%s\ncount=3\nunknown_since=0\n' "$((NOW-10))" \
    > "$TMP/recover.state"
}
# Watching resets the timer: 100s banked, watching, then
# healthy again starts from 0 and needs a fresh 120s.
preset_count; write_healthy_abs "$CS0" 222
MONO=2000000; run >/dev/null
MONO=2100000; run >/dev/null
write_state 5 0 0 30
MONO=2105000; out_w="$(run)"
write_healthy_abs "$CS0" 222
MONO=2110000; out="$(run)"
MONO=2229000; out2="$(run)"
printf '%s' "$out_w" | grep -q '^verdict=watching ' \
  && printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out2" | grep -q 'healthy_sustained_s=119 ' \
  && printf '%s' "$out2" | grep -q 'recoveries=3$'
ok "watching resets sustained-healthy timer" $?

# Lock none resets (no splicing): 60s banked, lock vanishes
# for 600 monotonic seconds -> span back to 0; live lock then
# needs a fresh full 120s to clear.
preset_count; write_healthy_abs "$CS0" 222
MONO=3000000; run >/dev/null
MONO=3060000; run >/dev/null
rm -f "$TMP/sup.lock"
MONO=3660000; out="$(run)"
printf '%s\n' "$SUP_PID" > "$TMP/sup.lock"
MONO=3660000; run >/dev/null
MONO=3719000; out2="$(run)"
MONO=3779000; out3="$(run)"
MONO=3780000; out4="$(run)"
printf '%s' "$out" | grep -q 'lock_holder=none' \
  && printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$' \
  && printf '%s' "$out2" | grep -q 'healthy_sustained_s=59 ' \
  && printf '%s' "$out3" | grep -q 'healthy_sustained_s=119 ' \
  && printf '%s' "$out3" | grep -q 'recoveries=3$' \
  && printf '%s' "$out4" | grep -q 'recoveries=0$'
ok "lock none resets sustained-healthy span (no splicing)" $?

# Lock unreadable resets the same way, banked span included.
preset_count; write_healthy_abs "$CS0" 222
MONO=4000000; run >/dev/null
MONO=4060000; run >/dev/null
printf 'garbage\n' > "$TMP/sup.lock"
MONO=4600000; out="$(run)"
printf '%s\n' "$SUP_PID" > "$TMP/sup.lock"
printf '%s' "$out" | grep -q 'lock_holder=unreadable' \
  && printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$'
ok "lock unreadable resets sustained-healthy span" $?

# Monotonic clock unreadable (-1) is a value, not a usage
# error: healthy verdict still prints, span resets, count
# kept; and dead-daemon recovery still runs without it.
preset_count; write_healthy_abs "$CS0" 222
MONO=4500000; run >/dev/null
MONO=4560000; run >/dev/null
MONO=-1; out="$(run)"; code=$?
[ "$code" = 0 ] \
  && printf '%s' "$out" | grep -q '^verdict=healthy ' \
  && printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$'
ok "monotonic clock unreadable resets span, no exit 2" $?

# connectedSince missing never clears, however long healthy.
preset_count; write_state 10 1 1 -1
MONO=5000000; run >/dev/null
MONO=5600000; out="$(run)"
printf '%s' "$out" | grep -q '^verdict=healthy ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$' \
  && grep -q '^count=3$' "$TMP/recover.state"
ok "missing connectedSince never clears recovery count" $?

# Process restart (child pid change) resets the span; a
# reconnect (connectedSince change) does too.
preset_count; write_healthy_abs "$CS0" 222
MONO=6000000; run >/dev/null
MONO=6100000; run >/dev/null
write_healthy_abs "$CS0" 999
MONO=6105000; out="$(run)"
write_healthy_abs "$((CS0+60))" 999
MONO=6205000; out2="$(run)"
printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$' \
  && printf '%s' "$out2" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out2" | grep -q 'recoveries=3$'
ok "process restart and reconnect reset sustained timer" $?

# Wall-clock jump grants nothing: wall +100000s, monotonic
# only +10s -> sustained 10, no clear. (Absolute
# connectedSince keeps the connection identity unchanged.)
preset_count; write_healthy_abs "$CS0" 222
MONO=7000000; run >/dev/null
NOW_SAVE="$NOW"; NOW=$((NOW+100000))
write_healthy_abs "$CS0" 222
MONO=7010000; out="$(run)"
NOW="$NOW_SAVE"
printf '%s' "$out" | grep -q 'healthy_sustained_s=10 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$'
ok "wall-clock jump does not grant sustained healthy" $?

# Monotonic clock going backwards (host restart) resets.
preset_count; write_healthy_abs "$CS0" 222
MONO=8000000; run >/dev/null
MONO=8100000; run >/dev/null
MONO=5000; out="$(run)"
printf '%s' "$out" | grep -q 'healthy_sustained_s=0 ' \
  && printf '%s' "$out" | grep -q 'recoveries=3$'
ok "monotonic clock backwards resets sustained timer" $?

# Recovery attempt resets the timer and the recovered verdict
# does not start it: 100s banked, attempt recovers, next
# healthy wake starts at 0 with the count still standing.
printf 'last=%s\ncount=3\nunknown_since=0\n' "$((NOW-10000))" \
  > "$TMP/recover.state"
write_healthy_abs "$CS0" 222
MONO=9000000; run >/dev/null
MONO=9100000; run >/dev/null
write_state 5 0 0 400
MONO=9105000; out="$(run)"; code=$?
write_healthy_abs "$CS0" 444
MONO=9205000; out2="$(run)"
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && printf '%s' "$out2" | grep -q 'healthy_sustained_s=0 ' \
  && ! printf '%s' "$out2" | grep -q 'recoveries=0$'
ok "attempt resets timer, recovered does not start it" $?

# Healthy with a failed proxy probe still sustains and clears
# (exit 3 preserved).
cat > "$TMP/refresh-probefail.sh" <<'EOS'
#!/usr/bin/env bash
echo "verdict=probe-failed"; exit 3
EOS
preset_count; write_healthy_abs "$CS0" 222
MONO=10000000; run >/dev/null
MONO=10120000
out="$(REFRESH_OVERRIDE="bash $TMP/refresh-probefail.sh" run)"
code=$?
[ "$code" = 3 ] && printf '%s' "$out" | grep -q '^verdict=healthy ' \
  && printf '%s' "$out" | grep -q 'recoveries=0$'
ok "probe-failed healthy still clears after 120s, exit 3" $?

# --- Lock liveness negatives (slice C) ---
# Unconfigured liveness + missing lock: fresh state alone is
# never healthy; watching, no restart, no cooldown bypass.
rm -f "$TMP/recover.state" "$TMP/sup.lock"; write_state 10 1 1 -1
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=watching ' \
  && printf '%s' "$out" | grep -q 'lock_holder=none' \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ]
ok "unconfigured liveness + lock none is not healthy" $?

# Unreadable lock (garbage and pid 0): same watching.
printf 'garbage\n' > "$TMP/sup.lock"; write_state 10 1 1 -1
out="$(run)"; code=$?
printf '0\n' > "$TMP/sup.lock"; write_state 10 1 1 -1
out2="$(run)"; code2=$?
[ "$code" = 0 ] && [ "$code2" = 0 ] \
  && printf '%s' "$out" | grep -q '^verdict=watching ' \
  && printf '%s' "$out" | grep -q 'lock_holder=unreadable' \
  && printf '%s' "$out2" | grep -q '^verdict=watching ' \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ]
ok "unconfigured liveness + lock unreadable is not healthy" $?

# Stale lock (dead holder) proves supervisor gone: daemon-down
# recovery despite fresh healthy-looking state, exactly once.
rm -f "$TMP/recover.state"; printf '999999\n' > "$TMP/sup.lock"
write_state 10 1 1 -1
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && printf '%s' "$out" | grep -q 'daemon_down=1' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "unconfigured liveness + stale lock recovers" $?

# Stale lock bypasses cooldown and queue deferral like a
# configured daemon-down.
printf 'last=%s\ncount=3\nunknown_since=0\n' "$((NOW-10))" \
  > "$TMP/recover.state"
printf '999999\n' > "$TMP/sup.lock"; write_state 10 1 1 -1
touch -d "@$NOW" "$TMP/queue.json"
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
touch -d "@$((NOW-3600))" "$TMP/queue.json"
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "stale lock bypasses cooldown and queue deferral" $?

# Reused lock (live pid, wrong start ticks) is daemon-down too.
rm -f "$TMP/recover.state"; printf '%s:1\n' "$SUP_PID" > "$TMP/sup.lock"
write_state 10 1 1 -1
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && printf '%s' "$out" | grep -q 'daemon_down=1' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "reused lock is daemon down" $?

# Lock none does not block the over-threshold path: stale
# heartbeat still recovers (cooldown-gated as usual).
rm -f "$TMP/recover.state" "$TMP/sup.lock"; write_state 600 1 1 -1
before="$(count_of "$TMP/restart.count")"
out="$(run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=recovered ' \
  && [ "$(count_of "$TMP/restart.count")" = $((before+1)) ]
ok "lock none + heartbeat over threshold still recovers" $?

# Configured alive check keeps priority: stale lock does not
# veto a configured check that says alive.
rm -f "$TMP/recover.state"; printf '999999\n' > "$TMP/sup.lock"
write_state 10 1 1 -1
before="$(count_of "$TMP/restart.count")"
out="$(ALIVE_OVERRIDE=true run)"; code=$?
[ "$code" = 0 ] && printf '%s' "$out" | grep -q '^verdict=healthy ' \
  && [ "$(count_of "$TMP/restart.count")" = "$before" ]
ok "configured alive check wins over stale lock" $?

# Restart that leaves a stale lock is not recovered proof.
cat > "$TMP/restart-stale-lock.sh" <<EOF
#!/usr/bin/env bash
MB_TMP="$TMP" MB_NOW_S="$NOW" node -e 'const fs=require("fs");
  const now=Number(process.env.MB_NOW_S)*1000;
  const cs=new Date(now).toISOString();
  const t=new Date(now+1000).toISOString();
  fs.writeFileSync(process.env.MB_TMP+"/state.json",JSON.stringify(
    {health:{brokerConnected:true,subscribed:true,updatedAt:t,
    connectedSince:cs,disconnectedSince:null},updatedAt:t,
    supervisorPid:333,childPid:444}));'
EOF
rm -f "$TMP/recover.state"; printf '999999\n' > "$TMP/sup.lock"
write_state 10 1 1 -1
out="$(run_with_restart "$TMP/restart-stale-lock.sh")"; code=$?
[ "$code" = 20 ] && printf '%s' "$out" | grep -q '^verdict=recovery-failed ' \
  && printf '%s' "$out" | grep -q 'reason=daemon-down'
ok "restart leaving stale lock is not recovered proof" $?

printf '%s\n' "$SUP_PID" > "$TMP/sup.lock"

kill "$SUP_PID" 2>/dev/null

bash deploy/guardian-auto-recover.sh extra 2>/dev/null
[ "$?" = 2 ]; ok "args refused" $?

echo "guardian-auto-recover-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
