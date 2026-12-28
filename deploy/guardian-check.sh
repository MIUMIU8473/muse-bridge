#!/usr/bin/env bash
# Read-only guardian verdict for hook wake-up (design agreed
# 2026-12-19; this script never reinstalls anything).
# Trigger rule: reinstall is only *considered* when the unit is
# missing/inactive AND the daemon does not respond. A non-empty
# queue or transient broker disconnect never triggers.
# Exit: 0 ok | 10 reinstall-needed | 20 report-human | 2 usage/env
#       30 takeover-needed (unit file missing but a manual
#       supervisor keeps the daemon alive: guardian-reinstall may
#       safely take over — prepare unit, stop manual, enable --now;
#       an older reinstall script sees an unknown exit and safely
#       degrades to report-human)
#       40 session-bound (MB_SESSION_BOUND=1, set only after a
#       CONNECT probe proved exec reachable + unit auth under the
#       same proxy hash and target class: never auto-takeover or
#       reinstall a unit that cannot use this proxy; manual
#       supervisor + wake-refresh stays the design. An older
#       reinstall script sees an unknown exit and safely degrades
#       to report-human)
# Overrides for tests: MB_SESSION_BOUND, MB_UNIT_FILE, MB_UNIT_NAME (default: unit
# file basename; ends differ, e.g. muc-daemon.service), MB_SYSTEMCTL,
# MB_DAEMON_PING, MB_DAEMON_STATUS_CMD,
# MB_HEARTBEAT_AGE_S (seconds; default: age of supervisor state file).
set -u
if [ "$#" -gt 0 ]; then
  echo "错误：guardian-check.sh 不接受参数（$# 个）。用法: guardian-check.sh（无参数，配置走 MB_* 环境变量）" >&2
  exit 2
fi
UNIT_FILE="${MB_UNIT_FILE:-/etc/systemd/system/muse-bridge.service}"
SYSTEMCTL="${MB_SYSTEMCTL:-systemctl}"
UNIT_NAME="${MB_UNIT_NAME:-$(basename "$UNIT_FILE")}"
# Default ping must be an absolute repo path: hooks/timers may run
# with cwd=/ (measured 2026-12-19, relative path made a healthy
# daemon look dead and verdict report-human).
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PING_CMD="${MB_DAEMON_PING:-node $REPO/client/daemon.js ping}"
STATUS_CMD="${MB_DAEMON_STATUS_CMD:-node $REPO/client/daemon.js status}"

# Unit name shape is config, not evidence: a name starting with '-'
# would be parsed by systemctl as an option (false inactive ->
# needless reinstall), and '/' breaks mktemp paths downstream.
# Real names (muc-daemon.service, muse-bridge.service, @instance)
# must pass; anything else is a usage/env error (exit 2), never a
# verdict. A directory at UNIT_FILE likewise cannot be a unit.
if ! [[ "$UNIT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?\.(service|timer|socket|target|path|slice|scope|mount|automount|device|swap)$ ]]; then
  echo "错误：unit 名形状非法（须为 name[@instance].service 等 systemd unit 名）" >&2; exit 2
fi
if [ -d "$UNIT_FILE" ]; then
  echo "错误：MB_UNIT_FILE 是目录，不是 unit 文件" >&2; exit 2
fi

# Lock-holder evidence, same discrimination as client/daemon.js
# (pid alive + cmdline `daemon.js supervise` + start-ticks match
# when the lock records pid:startTicks). Read-only: reported as
# lock_holder=none|live|stale|reused|unreadable, verdict unchanged.
# A reused pid — even a same-name supervise of another state dir —
# must not read as a live holder (2026-12-28 00:33 misjudgment).
lock_holder=none
_sup_lock="${MB_SUPERVISOR_LOCK:-$HOME/.muse-bridge/daemon-supervisor.lock}"
if [ -f "$_sup_lock" ]; then
  _holder="$(cat "$_sup_lock" 2>/dev/null || true)"
  case "$_holder" in
    ''|*[!0-9:]*|:*|*:*:*|*:) lock_holder=unreadable ;;
    *)
      _pid="${_holder%%:*}"; _ticks=""
      case "$_holder" in *:*) _ticks="${_holder#*:}" ;; esac
      # pid 0 (or all-zero) is never a holder: kill -0 0 probes the
      # caller's process group and would misread as live. Same
      # rejection as daemon.js parseLockHolder (pid <= 0).
      case "$_pid" in *[!0]*) ;; *) _pid="" ;; esac
      if [ -z "$_pid" ]; then lock_holder=unreadable
      elif ! kill -0 "$_pid" 2>/dev/null; then lock_holder=stale
      elif [ -r "/proc/$_pid/cmdline" ] \
           && ! tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null \
                | grep -q 'daemon.js supervise'; then lock_holder=stale
      elif [ -n "$_ticks" ] && [ -r "/proc/$_pid/stat" ]; then
        _now_ticks="$(sed 's/^.*) //' "/proc/$_pid/stat" 2>/dev/null \
          | awk '{print $20}')"
        if [ -n "$_now_ticks" ] && [ "$_now_ticks" != "$_ticks" ]; then
          lock_holder=reused
        else lock_holder=live; fi
      else lock_holder=live; fi ;;
  esac
fi

unit_present=0; unit_active=0; daemon_ok=0
[ -f "$UNIT_FILE" ] && unit_present=1
if [ "$unit_present" = 1 ] && "$SYSTEMCTL" is-active --quiet "$UNIT_NAME" 2>/dev/null; then
  unit_active=1
fi
if eval "$PING_CMD" >/dev/null 2>&1; then daemon_ok=1; fi

# A responding socket with a stale heartbeat is a false-alive:
# never verdict=ok (agreed 2026-12-19).
if [ "${MB_HEARTBEAT_AGE_S+x}" = x ]; then
  hb_age="$MB_HEARTBEAT_AGE_S"
else
  state="${MB_SUPERVISOR_STATE:-$HOME/.muse-bridge/daemon-supervisor.json}"
  if [ -f "$state" ]; then
    hb_age=$(( $(date +%s) - $(stat -c %Y "$state" 2>/dev/null || echo 0) ))
  else hb_age=999999; fi
fi
# Heartbeat age is evidence: only a plain non-negative integer
# (optional leading +, leading zeros allowed) is trusted. Empty,
# float, spaces, negative, non-numeric or absurdly long values are
# untrusted and must never verdict=ok. The length guard runs before
# any arithmetic so huge values cannot overflow back to fresh.
hb_valid=1
if ! [[ "$hb_age" =~ ^\+?[0-9]+$ ]]; then hb_valid=0; fi
hb_digits="${hb_age#+}"
if [ "${#hb_digits}" -gt 9 ]; then hb_valid=0; fi
if [ "$hb_valid" = 1 ]; then
  hb_age=$((10#$hb_digits))
  fields="unit_present=$unit_present unit_active=$unit_active daemon_responds=$daemon_ok heartbeat_age_s=$hb_age lock_holder=$lock_holder"
else
  printf 'unit_present=%s unit_active=%s daemon_responds=%s heartbeat_age_s=%q lock_holder=%s manual_supervisor=0 guardian_source=- queue_remaining=-\n' \
    "$unit_present" "$unit_active" "$daemon_ok" "$hb_age" "$lock_holder"
  echo "verdict=report-human"; exit 20
fi
manual_supervisor=0; guardian_source=-; queue_remaining=-
# Takeover discrimination (batch 1, 2026-12-22): unit file missing
# + daemon alive is NOT automatically report-human. If the daemon
# reports supervised=1, whoever supervises it cannot be the
# missing unit — it is a manual (autostart/hook) supervisor, and
# guardian-reinstall may take over. guardianSource is read from
# the daemon's own status: manual/unknown/null qualify, and
# systemd-system qualifies too (with the unit file gone that
# claim can only be env-file residue from before the host
# replacement). Another OS guardian (systemd-user/launchd/
# windows-service) still owning the daemon, an unsupervised
# daemon, a stale heartbeat (false-alive) or an unreadable status
# all stay report-human — never fight a guardian we cannot see.
if [ "$unit_present" = 0 ] && [ "$unit_active" = 0 ] \
   && [ "$daemon_ok" = 1 ] && [ "$hb_age" -lt 120 ]; then
  status_json="$(eval "$STATUS_CMD" 2>/dev/null)"; status_code=$?
  parsed=""
  if [ "$status_code" = 0 ] && [ -n "$status_json" ] \
     && command -v node >/dev/null 2>&1; then
    parsed="$(printf '%s' "$status_json" | node -e '
      let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{
        try{const r=JSON.parse(s);
          const sup=(r.supervised===true||
            (r.supervisor&&r.supervisor.supervised===true))?1:0;
          const src=r.guardianSource==null?"-":
            ["systemd-system","systemd-user","launchd",
            "windows-service","manual","unknown"]
            .includes(r.guardianSource)?r.guardianSource:"invalid";
          const q=Number.isInteger(r.queueRemaining)&&
            r.queueRemaining>=0?r.queueRemaining:"-";
          console.log([r.ok===true?1:0,sup,src,q].join(" "));
        }catch(e){console.log("0 0 - -")}
      })' 2>/dev/null)"
  fi
  set -- $parsed
  if [ "${1:-0}" = 1 ]; then
    manual_supervisor="${2:-0}"; guardian_source="${3:--}"
    queue_remaining="${4:--}"
  fi
fi
session_bound=0; [ "${MB_SESSION_BOUND:-}" = 1 ] && session_bound=1
echo "$fields manual_supervisor=$manual_supervisor guardian_source=$guardian_source queue_remaining=$queue_remaining session_bound=$session_bound"
if [ "$unit_active" = 1 ] && [ "$daemon_ok" = 1 ] && [ "$hb_age" -ge 120 ]; then
  echo "verdict=report-human"; exit 20
fi
if [ "$unit_active" = 1 ] && [ "$daemon_ok" = 1 ]; then
  echo "verdict=ok"; exit 0
fi
if [ "$unit_active" = 0 ] && [ "$daemon_ok" = 0 ]; then
  if [ "$session_bound" = 1 ]; then
    echo "verdict=session-bound"; exit 40
  fi
  echo "verdict=reinstall-needed"; exit 10
fi
if [ "$unit_present" = 0 ] && [ "$daemon_ok" = 1 ] \
   && [ "$manual_supervisor" = 1 ]; then
  case "$guardian_source" in
    manual|unknown|-|systemd-system)
      if [ "$session_bound" = 1 ]; then
        echo "verdict=session-bound"; exit 40
      fi
      echo "verdict=takeover-needed"; exit 30 ;;
  esac
fi
# Unit present but inactive with daemon alive (intentional stop /
# failed unit — a human decides), unit fine but daemon dead
# (systemd should revive; do not race it), another OS guardian in
# charge, unsupervised daemon, or false-alive: report-human.
echo "verdict=report-human"; exit 20
