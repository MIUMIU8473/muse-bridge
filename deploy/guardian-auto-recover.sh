#!/usr/bin/env bash
# Guardian auto-recovery, callable from a ~30s hook (定版
# 2026-12-29, 小MIUMIU 07:16/07:31): one slice that decides from
# the supervisor state file whether this wake only refreshes the
# proxy or also restarts the daemon.
#
#   healthy   heartbeat age <= MB_HEARTBEAT_MAX_S (90) AND
#             brokerConnected AND subscribed AND no
#             disconnectedSince: refresh proxy only, never restart.
#   watching  unhealthy but under threshold (transient disconnect
#             the daemon's own reconnect/backoff owns): refresh
#             proxy (the daemon re-reads proxy.env on reconnect),
#             never restart.
#   recover   heartbeat age > 90 OR disconnectedSince older than
#             MB_DISCONNECTED_MAX_S (300 -- above the daemon's own
#             60s-capped reconnect ladder plus the 5min proxy
#             rebuild rate limit, so guardian never restarts a
#             daemon that is still self-healing; a restart
#             mid-flush drops the in-flight ack, the queue head
#             never clears and re-sends pile up behind it,
#             2026-12-30 ack/queue audit): in THIS exec session,
#             first refresh proxy (probe-verified, atomic, probe
#             failure keeps the old proxy.env and never prints the
#             value — deploy/proxy-env-refresh.sh), then restart
#             supervisor/daemon once, then poll the read-back.
#             Refresh and restart must share one session: doing
#             them across sessions stalls the WSS reconnect
#             (measured 2026-12-29, three seats aligned).
#             A probe failure does not block the restart: the
#             daemon is already over threshold on the old proxy,
#             and a hung supervisor needs the restart either way;
#             the verdict names proxy=probe-failed so the seat
#             sees the candidate was rejected.
#
# Daemon-down bypass (Mua seat 2026-12-30 06:03: process gone,
# guardian still verdict healthy off a fresh state file, then
# cooldown would have gated the restart): when a liveness check
# is configured (MB_DAEMON_ALIVE_CMD, or MB_UNIT_NAME for a
# systemctl is-active check) and it says the daemon process/unit
# is down, the state file is not trusted -- verdict is never
# healthy/watching and the cooldown does not gate the restart.
# No liveness check configured (slice C): the supervisor lock
# is the liveness evidence. A stale/reused lock holder proves
# the supervisor is gone, so it counts as daemon-down exactly
# like a configured check. A missing/unreadable lock proves
# nothing (wrong lock path, non-supervise start): it only
# revokes healthy -- verdict drops to watching, no cooldown
# bypass -- so a fresh state file alone can never read healthy
# for a vanished process, and a misconfigured lock path cannot
# restart-loop. A configured check keeps priority: the lock
# never vetoes it. The daemon-down bypass also skips the queue
# deferral below: a vanished process has no flush to protect.
#
# Heartbeat unknown (state file missing/unparseable, hb=-1) is
# NOT over threshold by itself: one unreadable wake must not
# restart a daemon that may be mid-flush. Unknown persisting
# past MB_DISCONNECTED_MAX_S across wakes (first-seen persisted
# in the recover state) does recover -- a state file that never
# comes back is a hung supervisor, not a transient read error.
#
# Queue/flush deferral: before restarting a live daemon, if the
# outbox queue is non-empty AND flush looks active (queue file
# written within MB_QUEUE_ACTIVE_S (90), or connected with an
# ack that fresh), verdict deferred-queue: refresh proxy, do
# not restart, do not consume cooldown. Bounded: a disconnect
# older than twice MB_DISCONNECTED_MAX_S restarts anyway, so a
# stuck queue cannot defer recovery forever.
#
# Anti-loop: single-instance flock (a concurrent wake verdicts
# locked and does nothing) plus a persisted cooldown, mapped to
# the three daemon states (Rust 定版 2027-01-02):
#   ① healthy (process alive, conn/sub=true): clears the
#      recovery count and cooldown anchor (count=0, last=0,
#      persisted) only after healthy has been sustained for
#      MB_HEALTHY_CLEAR_S (120, guardian slice B, Rust 定版
#      2027-01-02) -- a single healthy wake right after a
#      restart must not erase the anti-loop history before the
#      daemon proves it can stay up. Sustained means observed
#      healthy wakes spanning >=120s on a monotonic clock
#      (/proc/uptime; wall-clock jumps neither grant nor revoke
#      the span) under one unchanged connectedSince and one
#      unchanged child pid (a process restart or a reconnect
#      restarts the span). While the supervisor lock holder is
#      not live (none/unreadable/stale/reused -- same
#      discrimination as guardian-check.sh), or the child pid /
#      monotonic clock is unreadable, the whole span resets:
#      banked seconds never splice across an unproven gap
#      (go review 2027-01-02: sustained means continuous).
#      A missing connectedSince never clears and resets the
#      timer. Watching, cooldown, deferred-queue and any
#      recovery attempt reset the timer; the recovered verdict
#      itself does not start it (the next healthy wake does).
#      Timer state persists in the recover state file across
#      wakes; once the count is clear, healthy wakes write
#      nothing. This includes healthy with a failed proxy
#      probe (exit 3): probe failure does not break the span.
#   ② alive-unhealthy (process alive, conn/sub=false, over
#      threshold): the next recovery waits MB_COOLDOWN_S (300)
#      doubling per consecutive recovery, capped at 3600; once
#      health is sustained again ① clears the count (a quiet
#      hour also resets it at the next recovery). Watching
#      (alive-unhealthy under threshold) does not clear it and
#      resets the sustained-healthy timer.
#   ③ dead (process gone): bypasses the cooldown and restarts
#      immediately (daemon-down bypass above).
# The recovered verdict itself does not decay the count -- it
# keeps recoveries=<n> as evidence of the restart and does
# not start the sustained-healthy timer; healthy wakes after
# it clear the count via ① once the span reaches the mark.
# Every path prints exactly one verdict line carrying
# conn/sub/queue/recoveries so a hook log line is the read-back.
#
# Exit: 0 healthy/watching/cooldown/locked/recovered |
#       3 healthy but proxy probe failed (old proxy.env kept) |
#       20 recovery attempted, read-back still unhealthy |
#       2 usage/env error.
# Overrides (tests): MB_SUPERVISOR_STATE, MB_QUEUE_FILE,
# MB_PROXY_REFRESH_CMD, MB_RESTART_CMD, MB_SYSTEMCTL, MB_UNIT_NAME,
# MB_RECOVER_STATE, MB_RECOVER_LOCK, MB_NOW_S, MB_HEARTBEAT_MAX_S,
# MB_DAEMON_ALIVE_CMD (exit 0 = daemon process alive),
# MB_DISCONNECTED_MAX_S, MB_QUEUE_ACTIVE_S, MB_COOLDOWN_S,
# MB_VERIFY_TIMEOUT_S, MB_VERIFY_POLL_S, MB_NOW_MS (test clock
# for the recovered-proof comparison; defaults to MB_NOW_S*1000
# when the second clock is pinned), MB_HEALTHY_CLEAR_S,
# MB_MONO_MS (test monotonic clock; default /proc/uptime),
# MB_SUPERVISOR_LOCK.
set -u
if [ "$#" -gt 0 ]; then
  echo "错误：guardian-auto-recover.sh 不接受参数（配置走 MB_* 环境变量）" >&2
  exit 2
fi
REPO="$(cd "$(dirname "$0")/.." && pwd)"
STATE_FILE="${MB_SUPERVISOR_STATE:-$HOME/.muse-bridge/daemon-supervisor.json}"
QUEUE_FILE="${MB_QUEUE_FILE:-$HOME/.muse-bridge/outbox-queue.json}"
REFRESH_CMD="${MB_PROXY_REFRESH_CMD:-bash $REPO/deploy/proxy-env-refresh.sh}"
RECOVER_STATE="${MB_RECOVER_STATE:-$HOME/.muse-bridge/guardian-auto-recover.state}"
LOCK_FILE="${MB_RECOVER_LOCK:-$HOME/.muse-bridge/guardian-auto-recover.lock}"
HB_MAX="${MB_HEARTBEAT_MAX_S:-90}"
DISC_MAX="${MB_DISCONNECTED_MAX_S:-300}"
QUEUE_ACTIVE="${MB_QUEUE_ACTIVE_S:-90}"
COOLDOWN="${MB_COOLDOWN_S:-300}"
VERIFY_TIMEOUT="${MB_VERIFY_TIMEOUT_S:-20}"
VERIFY_POLL="${MB_VERIFY_POLL_S:-2}"
HEALTHY_CLEAR="${MB_HEALTHY_CLEAR_S:-120}"
SUP_LOCK="${MB_SUPERVISOR_LOCK:-$HOME/.muse-bridge/daemon-supervisor.lock}"
for v in "$HB_MAX" "$DISC_MAX" "$QUEUE_ACTIVE" "$COOLDOWN" "$VERIFY_TIMEOUT" "$VERIFY_POLL" "$HEALTHY_CLEAR"; do
  case "$v" in ''|*[!0-9]*)
    echo "错误：阈值配置须为非负整数" >&2; exit 2 ;;
  esac
done
now_s() {
  if [ -n "${MB_NOW_S:-}" ]; then printf '%s' "$MB_NOW_S";
  else date +%s; fi
}
case "$(now_s)" in ''|*[!0-9]*)
  echo "错误：MB_NOW_S 须为 epoch 秒整数" >&2; exit 2 ;;
esac
now_ms() {
  if [ -n "${MB_NOW_MS:-}" ]; then printf '%s' "$MB_NOW_MS";
  elif [ -n "${MB_NOW_S:-}" ]; then printf '%s' "$((MB_NOW_S * 1000))";
  else date +%s%3N; fi
}
case "$(now_ms)" in ''|*[!0-9]*)
  echo "错误：MB_NOW_MS 须为 epoch 毫秒整数" >&2; exit 2 ;;
esac
# Monotonic milliseconds for the sustained-healthy span (slice
# B): /proc/uptime, immune to wall-clock jumps. -1 when
# unreadable (span resets, never clears on a guessed clock;
# -1 is a value, not a usage error -- the guardian must still
# run its dead-daemon recovery without a monotonic clock).
now_mono_ms() {
  if [ -n "${MB_MONO_MS:-}" ]; then printf '%s' "$MB_MONO_MS"; return; fi
  awk '{printf "%d", $1 * 1000}' /proc/uptime 2>/dev/null || printf '%s' -1
}
case "$(now_mono_ms)" in -1) ;;
  ''|*[!0-9]*)
  echo "错误：MB_MONO_MS 须为单调毫秒整数" >&2; exit 2 ;;
esac

mkdir -p "$(dirname "$LOCK_FILE")" "$(dirname "$RECOVER_STATE")" 2>/dev/null
exec 9>"$LOCK_FILE" || { echo "错误：无法打开锁文件" >&2; exit 2; }
if ! flock -n 9; then
  echo "verdict=locked conn=- sub=- queue=- recoveries=-"
  exit 0
fi

# Recovery history: last=<epoch> count=<n>, digits only trusted.
last=0; count=0; unknown_since=0
healthy_accum_ms=0; healthy_anchor_mono_ms=0
healthy_conn_since_ms=0; healthy_child_pid=0
if [ -f "$RECOVER_STATE" ]; then
  while IFS='=' read -r k v; do
    case "$v" in ''|*[!0-9]*) continue ;; esac
    case "$k" in
      last) last="$v" ;; count) count="$v" ;;
      unknown_since) unknown_since="$v" ;;
      healthy_accum_ms) healthy_accum_ms="$v" ;;
      healthy_anchor_mono_ms) healthy_anchor_mono_ms="$v" ;;
      healthy_conn_since_ms) healthy_conn_since_ms="$v" ;;
      healthy_child_pid) healthy_child_pid="$v" ;;
    esac
  done < "$RECOVER_STATE"
fi
write_recover_state() {
  tmp="$(mktemp "$(dirname "$RECOVER_STATE")/.auto-recover.XXXXXX")" \
    && printf 'last=%s\ncount=%s\nunknown_since=%s\nhealthy_accum_ms=%s\nhealthy_anchor_mono_ms=%s\nhealthy_conn_since_ms=%s\nhealthy_child_pid=%s\n' \
      "$last" "$count" "$unknown_since" "$healthy_accum_ms" \
      "$healthy_anchor_mono_ms" "$healthy_conn_since_ms" \
      "$healthy_child_pid" > "$tmp" \
    && chmod 600 "$tmp" && mv -f "$tmp" "$RECOVER_STATE"
}

# Sustained-healthy timer (slice B) helpers. Reset drops the
# whole span, banked seconds included (lock not live /
# identity unreadable resets too -- no splicing).
healthy_timer_reset() {
  healthy_accum_ms=0; healthy_anchor_mono_ms=0
  healthy_conn_since_ms=0; healthy_child_pid=0
}
healthy_timer_active() {
  [ "$healthy_conn_since_ms" != 0 ] || [ "$healthy_accum_ms" != 0 ] \
    || [ "$healthy_anchor_mono_ms" != 0 ]
}

# Supervisor lock holder, same discrimination as
# guardian-check.sh: none|live|stale|reused|unreadable.
lock_holder() {
  [ -f "$SUP_LOCK" ] || { echo none; return; }
  holder="$(cat "$SUP_LOCK" 2>/dev/null || true)"
  case "$holder" in
    ''|*[!0-9:]*|:*|*:*:*|*:) echo unreadable; return ;;
  esac
  pid="${holder%%:*}"; ticks=""
  case "$holder" in *:*) ticks="${holder#*:}" ;; esac
  case "$pid" in *[!0]*) ;; *) echo unreadable; return ;; esac
  if ! kill -0 "$pid" 2>/dev/null; then echo stale; return; fi
  if [ -r "/proc/$pid/cmdline" ] \
     && ! tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null \
          | grep -q 'daemon.js supervise'; then
    echo stale; return
  fi
  if [ -n "$ticks" ] && [ -r "/proc/$pid/stat" ]; then
    now_ticks="$(sed 's/^.*) //' "/proc/$pid/stat" 2>/dev/null \
      | awk '{print $20}')"
    if [ -n "$now_ticks" ] && [ "$now_ticks" != "$ticks" ]; then
      echo reused; return
    fi
  fi
  echo live
}

queue_len() {
  node -e 'try{const d=require("fs").readFileSync(process.argv[1],"utf8");
    const q=JSON.parse(d);const n=Array.isArray(q.items)?q.items.length:-1;
    console.log(n>=0?n:"-")}catch(e){console.log("-")}' \
    "$QUEUE_FILE" 2>/dev/null || echo -
}

queue_age_s() {
  MB_QUEUE_FILE="$QUEUE_FILE" MB_NOW_S="$(now_s)" node -e '
    try{const m=require("fs").statSync(process.env.MB_QUEUE_FILE).mtimeMs;
      console.log(Math.max(0,Math.round(
        Number(process.env.MB_NOW_S)-m/1000)))}
    catch(e){console.log(-1)}' 2>/dev/null || echo -1
}

# daemon_down: 0 only on positive proof the process/unit is
# gone: a configured liveness check reporting down, or (slice
# C, unconfigured) a stale/reused supervisor lock holder.
# Unknown (missing/unreadable lock) is not down.
daemon_down() {
  if [ -n "${MB_DAEMON_ALIVE_CMD:-}" ]; then
    eval "$MB_DAEMON_ALIVE_CMD" >/dev/null 2>&1 9>&- && return 1
    return 0
  fi
  if [ -n "${MB_UNIT_NAME:-}" ]; then
    "${MB_SYSTEMCTL:-systemctl}" is-active --quiet "$MB_UNIT_NAME" \
      >/dev/null 2>&1 && return 1
    return 0
  fi
  case "$(lock_holder)" in
    stale|reused) return 0 ;;
  esac
  return 1
}

# One parse of the supervisor state:
# "conn sub hb_age_s disc_age_s ack_age_s updated_at_ms
# connected_since_ms supervisor_pid child_pid" with -1 for
# unknown. Heartbeat age is
# health.updatedAt, falling back to the state file mtime; the
# two *_ms fields are the parsed health timestamps themselves
# (no mtime fallback -- the recovered proof below must not be
# satisfiable by a merely fresh file). A missing/unparseable
# state is heartbeat-unknown (watch first, recover only if it
# persists -- see header).
read_health() {
  MB_STATE_FILE="$STATE_FILE" MB_NOW_S="$(now_s)" node -e '
    const fs=require("fs");
    let conn=0,sub=0,hb=-1,disc=-1,ack=-1,upd=-1,cs=-1,sup=-1,child=-1;
    try{
      const raw=fs.readFileSync(process.env.MB_STATE_FILE,"utf8");
      const d=JSON.parse(raw), h=d.health||{};
      conn=h.brokerConnected===true?1:0;
      sub=h.subscribed===true?1:0;
      const now=Number(process.env.MB_NOW_S)*1000;
      let t=Date.parse(h.updatedAt||d.updatedAt||"");
      if(Number.isFinite(t)) upd=t;
      const cst=Date.parse(h.connectedSince||"");
      if(Number.isFinite(cst)) cs=cst;
      if(Number.isInteger(d.supervisorPid)&&d.supervisorPid>0)
        sup=d.supervisorPid;
      if(Number.isInteger(d.childPid)&&d.childPid>0)
        child=d.childPid;
      if(!Number.isFinite(t))
        t=fs.statSync(process.env.MB_STATE_FILE).mtimeMs;
      hb=Math.max(0,Math.round((now-t)/1000));
      const at=Date.parse(h.lastAckAt||"");
      if(Number.isFinite(at)) ack=Math.max(0,Math.round((now-at)/1000));
      if(h.disconnectedSince){
        const dt=Date.parse(h.disconnectedSince);
        disc=Number.isFinite(dt)?Math.max(0,Math.round((now-dt)/1000)):-2;
      }
    }catch(e){}
    console.log([conn,sub,hb,disc,ack,upd,cs,sup,child].join(" "));' 2>/dev/null \
    || echo "0 0 -1 -1 -1 -1 -1 -1 -1"
}

refresh_code=0; proxy=error
refresh_proxy() {
  # Sets $proxy (verdict token) and $refresh_code in this shell;
  # command substitution would lose the exit code to a subshell.
  out="$(eval "$REFRESH_CMD" 2>/dev/null)"; refresh_code=$?
  proxy="$(printf '%s' "$out" | sed -n 's/.*verdict=\([a-z-]*\).*/\1/p' \
    | head -1)"
  [ -n "$proxy" ] || proxy=error
}

set -- $(read_health)
conn="${1:-0}"; sub="${2:-0}"; hb="${3:--1}"; disc="${4:--1}"
ack_age="${5:--1}"; cs_ms="${7:--1}"; child_pid="${9:--1}"
now="$(now_s)"

down=0; daemon_down && down=1
lock_state="$(lock_holder)"
liveness_configured=0
if [ -n "${MB_DAEMON_ALIVE_CMD:-}" ] || [ -n "${MB_UNIT_NAME:-}" ]; then
  liveness_configured=1
fi
healthy=0
if [ "$down" = 0 ] && [ "$conn" = 1 ] && [ "$sub" = 1 ] && [ "$disc" = -1 ] \
   && [ "$hb" -ge 0 ] && [ "$hb" -le "$HB_MAX" ] \
   && { [ "$liveness_configured" = 1 ] || [ "$lock_state" = live ]; }; then
  healthy=1
fi
# Heartbeat-unknown persistence: stamp first sighting, clear on
# any readable heartbeat. Unknown alone never restarts; unknown
# older than DISC_MAX does.
unknown_age=-1
if [ "$hb" -lt 0 ]; then
  if [ "$unknown_since" = 0 ] || [ "$unknown_since" -gt "$now" ]; then
    unknown_since="$now"; write_recover_state
  fi
  unknown_age=$((now - unknown_since))
elif [ "$unknown_since" != 0 ]; then
  unknown_since=0; write_recover_state
fi
over=0
if [ "$down" = 1 ] || [ "$hb" -gt "$HB_MAX" ] || [ "$disc" = -2 ] \
   || { [ "$disc" -ge 0 ] && [ "$disc" -gt "$DISC_MAX" ]; } \
   || { [ "$unknown_age" -ge 0 ] && [ "$unknown_age" -gt "$DISC_MAX" ]; }; then
  over=1
fi

if [ "$healthy" = 1 ] || [ "$over" = 0 ]; then
  refresh_proxy
  sustained_ms=0
  if [ "$healthy" = 1 ]; then
    verdict=healthy
    # ① sustained healthy (slice B): clear count/cooldown only
    # after >=HEALTHY_CLEAR s of observed healthy under the
    # same connectedSince + child pid on the monotonic clock,
    # lock holder live. Includes the proxy-probe-failed exit-3
    # path below. Watching resets the timer, never clears.
    mono_ms="$(now_mono_ms)"
    if [ "$count" = 0 ] && [ "$last" = 0 ]; then
      if healthy_timer_active; then
        healthy_timer_reset; write_recover_state
      fi
    elif [ "$cs_ms" -le 0 ]; then
      # No connectedSince: never clears, timer resets.
      if healthy_timer_active; then
        healthy_timer_reset; write_recover_state
      fi
    elif [ "$lock_state" != live ] || [ "$child_pid" -le 0 ] \
         || [ "$mono_ms" -lt 0 ]; then
      # Unproven span: reset outright. Banked seconds must
      # not splice across a lock/identity/clock gap.
      if healthy_timer_active; then
        healthy_timer_reset; write_recover_state
      fi
      sustained_ms=0
    elif [ "$healthy_conn_since_ms" != "$cs_ms" ] \
         || [ "$healthy_child_pid" != "$child_pid" ] \
         || { [ "$healthy_anchor_mono_ms" != 0 ] \
              && [ "$mono_ms" -lt "$healthy_anchor_mono_ms" ]; }; then
      # First observed healthy wake for this connection/process
      # (or monotonic clock went backwards: host restarted):
      # the span starts now, nothing clears yet.
      healthy_accum_ms=0; healthy_anchor_mono_ms="$mono_ms"
      healthy_conn_since_ms="$cs_ms"; healthy_child_pid="$child_pid"
      write_recover_state
    else
      if [ "$healthy_anchor_mono_ms" != 0 ]; then
        healthy_accum_ms=$((healthy_accum_ms \
          + mono_ms - healthy_anchor_mono_ms))
      fi
      healthy_anchor_mono_ms="$mono_ms"
      sustained_ms="$healthy_accum_ms"
      if [ "$healthy_accum_ms" -ge $((HEALTHY_CLEAR * 1000)) ]; then
        count=0; last=0; healthy_timer_reset
      fi
      write_recover_state
    fi
  else
    verdict=watching
    if healthy_timer_active; then
      healthy_timer_reset; write_recover_state
    fi
  fi
  echo "verdict=$verdict proxy=$proxy conn=$conn sub=$sub queue=$(queue_len) heartbeat_age_s=$hb disconnected_age_s=$disc lock_holder=$lock_state healthy_sustained_s=$((sustained_ms / 1000)) recoveries=$count"
  if [ "$healthy" = 1 ] && [ "$refresh_code" = 3 ]; then exit 3; fi
  exit 0
fi

# Queue/flush deferral (live daemon only; vanished process
# bypasses): non-empty queue + active flush -> do not restart
# into the ack wait. Bounded by twice the disconnect threshold.
if [ "$down" = 0 ]; then
  qlen="$(queue_len)"; qage="$(queue_age_s)"
  flush_active=0
  if [ "$qage" -ge 0 ] && [ "$qage" -le "$QUEUE_ACTIVE" ]; then
    flush_active=1
  fi
  if [ "$conn" = 1 ] && [ "$ack_age" -ge 0 ] \
     && [ "$ack_age" -le "$QUEUE_ACTIVE" ]; then
    flush_active=1
  fi
  case "$qlen" in ''|*[!0-9]*) qlen=0 ;; esac
  if [ "$qlen" -gt 0 ] && [ "$flush_active" = 1 ] \
     && ! { [ "$disc" -ge 0 ] && [ "$disc" -gt $((DISC_MAX * 2)) ]; }; then
    if healthy_timer_active; then
      healthy_timer_reset; write_recover_state
    fi
    refresh_proxy
    echo "verdict=deferred-queue proxy=$proxy conn=$conn sub=$sub queue=$qlen queue_age_s=$qage ack_age_s=$ack_age heartbeat_age_s=$hb disconnected_age_s=$disc recoveries=$count"
    exit 0
  fi
fi

# Over threshold: cooldown gate before touching anything.
required="$COOLDOWN"
i=1
while [ "$i" -lt "$count" ] && [ "$required" -lt 3600 ]; do
  required=$((required * 2)); i=$((i + 1))
done
[ "$required" -gt 3600 ] && required=3600
if [ "$down" = 0 ] && [ "$last" -gt 0 ] && [ $((now - last)) -lt "$required" ]; then
  if healthy_timer_active; then
    healthy_timer_reset; write_recover_state
  fi
  echo "verdict=cooldown remaining_s=$((required - (now - last))) conn=$conn sub=$sub queue=$(queue_len) heartbeat_age_s=$hb disconnected_age_s=$disc recoveries=$count"
  exit 0
fi

# Same session, in order: probe-verified proxy refresh, then one
# restart. Default restart: systemctl restart of the seat's unit
# when it is active; otherwise guardian-reinstall owns the
# missing/inactive-unit discrimination (never fight it here).
refresh_proxy
restart_start_ms="$(now_ms)"
# Process identity before the restart, for the proof below: a
# restart that failed while the old daemon reconnected on its
# own produces post-restart timestamps from the same process.
set -- $(read_health)
pre_sup="${8:--1}"; pre_child="${9:--1}"
if [ -n "${MB_RESTART_CMD:-}" ]; then
  # Close the flock fd (9) for the restart command: a daemon it
  # spawns must not inherit the lock, or every later wake would
  # verdict locked for the daemon's whole lifetime (Mua seat,
  # 2026-12-29 live wiring test).
  eval "$MB_RESTART_CMD" >/dev/null 2>&1 9>&-; restart_code=$?
else
  unit="${MB_UNIT_NAME:-muse-bridge.service}"
  if "${MB_SYSTEMCTL:-systemctl}" is-active --quiet "$unit" 2>/dev/null; then
    "${MB_SYSTEMCTL:-systemctl}" restart "$unit" >/dev/null 2>&1
    restart_code=$?
  else
    bash "$REPO/deploy/guardian-reinstall.sh" >/dev/null 2>&1
    restart_code=$?
  fi
fi

if [ "$last" -gt 0 ] && [ $((now - last)) -gt 3600 ]; then
  count=1
else
  count=$((count + 1))
fi
last="$now"
# A recovery attempt resets the sustained-healthy timer; the
# recovered verdict does not start it (slice B).
healthy_timer_reset; write_recover_state

# Read-back poll with recovered proof (guardian slice A, Rust
# 定版 2027-01-02): conn/sub true with a fresh heartbeat is NOT
# proof by itself -- a restart command that failed, or did
# nothing while the old state file stayed fresh, must not
# verdict recovered. Recovered requires all of: restart_code=0,
# health.updatedAt strictly after the restart start (ms),
# health.connectedSince at/after the restart start (the broker
# connection postdates the restart, so it is the new daemon's),
# the configured liveness check no longer reporting down, and
# the conn/sub/disc/hb health shape. Timestamps must also not
# lie in the future beyond a 5s skew allowance (a future
# updatedAt otherwise clamps heartbeat age to 0=fresh), and
# when the pre-restart process identity was readable the
# post-restart state must name a different child pid (same
# child = the old daemon reconnected, not a restart). Anything else after the
# bounded wait is recovery-failed with a reason token (the
# attempt still consumed cooldown above, so refusing fake
# proof cannot open a restart loop).
waited=0; reason=unhealthy
while :; do
  set -- $(read_health)
  conn="${1:-0}"; sub="${2:-0}"; hb="${3:--1}"; disc="${4:--1}"
  upd_ms="${6:--1}"; cs_ms="${7:--1}"
  sup_pid="${8:--1}"; child_pid="${9:--1}"
  verify_now_ms="$(now_ms)"
  down_now=0; daemon_down && down_now=1
  if [ "$restart_code" != 0 ]; then reason=restart-code
  elif [ "$down_now" = 1 ]; then reason=daemon-down
  elif [ "$upd_ms" -le "$restart_start_ms" ]; then reason=stale-state
  elif [ "$cs_ms" -lt "$restart_start_ms" ]; then
    reason=connected-before-restart
  elif [ "$upd_ms" -gt $((verify_now_ms + 5000)) ] \
     || [ "$cs_ms" -gt $((verify_now_ms + 5000)) ]; then
    reason=future-timestamp
  elif [ "$pre_child" -gt 0 ] && { [ "$child_pid" -le 0 ] \
     || [ "$child_pid" = "$pre_child" ]; }; then
    # The child is the daemon holding the broker connection;
    # same child pid is the same process whatever the
    # supervisor pid says (go review 2027-01-02).
    reason=same-process
  elif [ "$conn" = 1 ] && [ "$sub" = 1 ] && [ "$disc" = -1 ] \
     && [ "$hb" -ge 0 ] && [ "$hb" -le "$HB_MAX" ]; then
    echo "verdict=recovered proxy=$proxy restart_code=$restart_code conn=$conn sub=$sub queue=$(queue_len) heartbeat_age_s=$hb daemon_down=$down recoveries=$count"
    exit 0
  else reason=unhealthy; fi
  [ "$waited" -ge "$VERIFY_TIMEOUT" ] && break
  sleep "$VERIFY_POLL"; waited=$((waited + VERIFY_POLL))
done
echo "verdict=recovery-failed reason=$reason proxy=$proxy restart_code=$restart_code conn=$conn sub=$sub queue=$(queue_len) heartbeat_age_s=$hb disconnected_age_s=$disc daemon_down=$down recoveries=$count"
exit 20
