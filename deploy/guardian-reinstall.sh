#!/usr/bin/env bash
# Automatic guardian reinstall on hook wake (design agreed 2026-12-19,
# deploy/README.md guardrails 1-6). Hook order matters: run this
# BEFORE any autostart fallback, or a hand-started supervisor makes
# the state "daemon alive, unit missing" and plain reinstall never
# triggers (that state is now takeover-needed exit 30, below, but
# hook order still avoids the extra switch).
#
# Acts on guardian-check exit 10 (unit missing/inactive AND daemon
# not responding) and exit 30 takeover-needed (unit file missing
# but a manual supervisor keeps the daemon alive — batch 1,
# 2026-12-22: prepare the unit while manual still runs, IPC-stop
# manual, bounded wait for the ping to die, enable --now at once,
# verify connected+subscribed; any failure after the stop rolls
# back to the manual fallback, never naked). Exit 0 = ok / no-op
# / already running,
# exit 10 is never returned, exit 20 = report-human (no retry loop:
# a failed attempt writes a marker and later triggers stop there
# until a human removes it or the unit is healthy again),
# exit 2 = usage/env error.
# Only the existing home env file and this repo's canonical unit
# template are used; unit content from outside is never accepted.
# Overrides: MB_UNIT_FILE, MB_UNIT_NAME (default: unit file
# basename; ends differ, e.g. muc-daemon.service — never hardcode
# one name and install a second guardian), MB_SYSTEMCTL,
# MB_DAEMON_PING,
# MB_DAEMON_STATUS_CMD, MB_DAEMON_STOP_CMD,
# MB_FALLBACK_START_CMD, MB_ENV_FILE, MB_STATE_DIR, MB_NODE_BIN,
# MB_COMPANION_UNIT_SOURCES (colon-separated absolute paths to this
# seat's own persistent copies of companion .timer/.service units,
# e.g. the online-check timer+service that triggers this script;
# a host replacement wipes them together with the daemon unit, and
# restoring only the daemon leaves the periodic check dead —
# measured 2026-12-23 14:49, timer restored by hand. Companions are
# restored on the ok and reinstalled paths: missing/changed file
# copied atomically into the unit dir + daemon-reload, timers
# enable --now and verified is-active, oneshot services enable
# (never --now: that would run the check re-entrantly) and verified
# is-enabled. Only sources the seat itself configured here are
# used, never peer-supplied unit content. Companion failure is
# report-human without burning the daemon failed marker, so the
# next trigger retries companions while the daemon stays up).
# A companion .service without [Install] reports is-enabled=static:
# enable is then a no-op, so only the file copy is verified and the
# output annotates static instead of claiming enabled. The ok path
# also reports proxy_age_s (mtime age of MB_PROXY_ENV_FILE, default
# ~/.muse-bridge/proxy.env, when it exists): proxy refresh failure
# used to be log-only with verdict=ok until the disconnect exposed
# it, so age over MB_PROXY_MAX_AGE_S (default 900) on the ok path is
# report-human -- unless this wake's refresh just succeeded with
# verdict=refreshed/unchanged (定版 2026-12-27): unchanged keeps
# mtime by design (mtime churn must not fake a rotation), so age
# then measures time since rotation, not refresh failure, and
# must not false-alarm. no-proxy-in-env / probe-failed / refresh
# error give no such evidence and the age check still applies.
# Seats without a proxy file report proxy_age_s=-,
# MB_VERIFY_POLL_S (default 5), MB_VERIFY_TIMEOUT_S (default 60),
# MB_TAKEOVER_STOP_TIMEOUT_S (default 15),
# MB_HEARTBEAT_AGE_S (passed to guardian-check).
set -u
if [ $# -gt 0 ]; then
  case "$1" in --*) _flag="${1%%=*}" ;; *) _flag="(非 flag 参数)" ;; esac
  echo "错误：未知参数 $_flag（用法：bash deploy/guardian-reinstall.sh，无参数）" >&2; exit 2
fi
REPO="$(cd "$(dirname "$0")/.." && pwd)"
UNIT_FILE="${MB_UNIT_FILE:-/etc/systemd/system/muse-bridge.service}"
SYSTEMCTL="${MB_SYSTEMCTL:-systemctl}"
UNIT_NAME="${MB_UNIT_NAME:-$(basename "$UNIT_FILE")}"
ENV_FILE="${MB_ENV_FILE:-$HOME/.config/muse-bridge/muse-bridge.env}"
STATE_DIR="${MB_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/muse-bridge}"
STATUS_CMD="${MB_DAEMON_STATUS_CMD:-node $REPO/client/daemon.js status}"
PING_CMD="${MB_DAEMON_PING:-node $REPO/client/daemon.js ping}"
STOP_CMD="${MB_DAEMON_STOP_CMD:-node $REPO/client/daemon.js stop}"
POLL_S="${MB_VERIFY_POLL_S:-5}"
TIMEOUT_S="${MB_VERIFY_TIMEOUT_S:-60}"
STOP_TIMEOUT_S="${MB_TAKEOVER_STOP_TIMEOUT_S:-15}"
for _v in "$POLL_S" "$TIMEOUT_S" "$STOP_TIMEOUT_S"; do
  case "$_v" in ''|*[!0-9]*)
    echo "错误：MB_VERIFY_POLL_S/MB_VERIFY_TIMEOUT_S/MB_TAKEOVER_STOP_TIMEOUT_S 必须是非负整数" >&2; exit 2 ;;
  esac
done
# Length caps before any arithmetic (huge values overflow the
# deadline) and value caps so one sleep cannot overshoot the
# deadline and hold the lock, blocking the recovery channel.
if [ "${#POLL_S}" -gt 4 ] || [ "${#TIMEOUT_S}" -gt 5 ] \
   || [ "${#STOP_TIMEOUT_S}" -gt 4 ] \
   || [ "$((10#$POLL_S))" -gt 300 ] || [ "$((10#$TIMEOUT_S))" -gt 3600 ] \
   || [ "$((10#$STOP_TIMEOUT_S))" -gt 300 ]; then
  echo "错误：MB_VERIFY_POLL_S 须 ≤300、MB_VERIFY_TIMEOUT_S 须 ≤3600、MB_TAKEOVER_STOP_TIMEOUT_S 须 ≤300" >&2; exit 2
fi
POLL_S=$((10#$POLL_S)); TIMEOUT_S=$((10#$TIMEOUT_S))
STOP_TIMEOUT_S=$((10#$STOP_TIMEOUT_S))
# Unit name/file shape (same rule as guardian-check): config
# errors exit 2 before any state dir/lock/marker is created.
if ! [[ "$UNIT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?\.(service|timer|socket|target|path|slice|scope|mount|automount|device|swap)$ ]]; then
  echo "错误：unit 名形状非法（须为 name[@instance].service 等 systemd unit 名）" >&2; exit 2
fi
if [ -d "$UNIT_FILE" ]; then
  echo "错误：MB_UNIT_FILE 是目录，不是 unit 文件" >&2; exit 2
fi
# Companion unit config shape (same exit-2-before-state rule):
# absolute source paths, .timer/.service basenames only, never the
# daemon unit itself, no duplicates.
COMPANION_SOURCES=()
if [ -n "${MB_COMPANION_UNIT_SOURCES:-}" ]; then
  IFS=: read -ra COMPANION_SOURCES <<< "$MB_COMPANION_UNIT_SOURCES"
  _seen=" "
  for _src in "${COMPANION_SOURCES[@]}"; do
    _name="$(basename "$_src")"
    case "$_src" in /*) ;; *)
      echo "错误：MB_COMPANION_UNIT_SOURCES 须为绝对路径清单" >&2; exit 2 ;;
    esac
    if ! [[ "$_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?\.(timer|service)$ ]] \
       || [ "$_name" = "$UNIT_NAME" ]; then
      echo "错误：companion unit 名非法或与 daemon unit 重名: $_name" >&2; exit 2
    fi
    case "$_seen" in *" $_name "*)
      echo "错误：companion unit 重复: $_name" >&2; exit 2 ;;
    esac
    _seen="$_seen$_name "
  done
fi
mkdir -p "$STATE_DIR" || { echo "错误：无法创建状态目录 $STATE_DIR" >&2; exit 2; }
LOG_FILE="$STATE_DIR/guardian-reinstall.log"
PENDING_FILE="$STATE_DIR/guardian-reinstall-pending-report.txt"
FAILED_FILE="$STATE_DIR/guardian-reinstall-failed.txt"
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$LOG_FILE"; }

# Restore companion units (see header). Echoes companions=none|ok|
# restored:<names>; returns non-zero on any failure (caller maps to
# report-human, no daemon failed marker).
ensure_companions() {
  if [ "${#COMPANION_SOURCES[@]}" = 0 ]; then
    echo "companions=none"; return 0
  fi
  _unit_dir="$(dirname "$UNIT_FILE")"
  mkdir -p "$_unit_dir" || { log "companions: cannot create unit dir $_unit_dir"; return 1; }
  _restored=""; _changed=0
  for _src in "${COMPANION_SOURCES[@]}"; do
    _name="$(basename "$_src")"; _dest="$_unit_dir/$_name"
    if [ -L "$_src" ] || [ ! -f "$_src" ]; then
      log "companions: persistent source missing or symlink: $_src"; return 1
    fi
    if [ -d "$_dest" ] || [ -L "$_dest" ]; then
      log "companions: dest is dir/symlink, refusing: $_dest"; return 1
    fi
    if ! cmp -s "$_src" "$_dest" 2>/dev/null; then
      _ctmp="$(mktemp "$_unit_dir/.$_name.XXXXXX")" || return 1
      if ! cat "$_src" > "$_ctmp" || ! chmod 644 "$_ctmp" \
         || ! mv "$_ctmp" "$_dest"; then
        rm -f "$_ctmp"; log "companions: copy failed $_src -> $_dest"; return 1
      fi
      _changed=1; _restored="${_restored:+$_restored,}$_name"
      log "companions: restored $_name from persistent source"
    fi
  done
  if [ "$_changed" = 1 ]; then
    "$SYSTEMCTL" daemon-reload >>"$LOG_FILE" 2>&1 \
      || { log "companions: daemon-reload failed"; return 1; }
  fi
  for _src in "${COMPANION_SOURCES[@]}"; do
    _name="$(basename "$_src")"
    case "$_name" in
      *.timer)
        if ! "$SYSTEMCTL" is-active --quiet "$_name" 2>/dev/null; then
          "$SYSTEMCTL" enable --now "$_name" >>"$LOG_FILE" 2>&1 \
            || { log "companions: enable --now $_name failed"; return 1; }
          _restored="${_restored:+$_restored,}$_name"
        fi
        "$SYSTEMCTL" is-active --quiet "$_name" 2>/dev/null \
          || { log "companions: $_name not active after enable (read-back)"; return 1; }
        ;;
      *.service)
        _enabled_state="$("$SYSTEMCTL" is-enabled "$_name" 2>/dev/null || true)"
        if [ "$_enabled_state" = static ]; then
          # No [Install]: enable cannot create a wants symlink.
          # The restored file (cmp-verified above) is the whole
          # guarantee; annotate, never claim enabled.
          log "companions: $_name is static (no [Install]); file verified, enable n/a"
          echo "companions_static=$_name"
        elif [ "$_enabled_state" != enabled ]; then
          "$SYSTEMCTL" enable "$_name" >>"$LOG_FILE" 2>&1 \
            || { log "companions: enable $_name failed"; return 1; }
          _restored="${_restored:+$_restored,}$_name"
          [ "$("$SYSTEMCTL" is-enabled "$_name" 2>/dev/null || true)" = enabled ] \
            || { log "companions: $_name not enabled after enable (read-back)"; return 1; }
        fi
        ;;
    esac
  done
  if [ -n "$_restored" ]; then
    # De-duplicate names restored by both copy and enable.
    _restored="$(printf '%s' "$_restored" | tr ',' '\n' | awk '!seen[$0]++' | paste -sd, -)"
    log "companions restored+verified: $_restored"
    echo "companions=restored:$_restored"
  else
    echo "companions=ok"
  fi
  return 0
}

# Single-instance lock (guardrail 2): a concurrent trigger is a no-op.
exec 9>"$STATE_DIR/guardian-reinstall.lock"
if ! flock -n 9; then
  echo "verdict=already-running"; exit 0
fi

# Live proxy refresh first (every hook wake): proxy tokens rotate
# per session, proxy.env is the daemon's live source. A refresh
# failure never blocks the reinstall verdict; it is logged only,
# and the old proxy.env stays untouched on a bad value.
proxy_refresh_out="$(bash "$REPO/deploy/proxy-env-refresh.sh" 2>/dev/null)"
proxy_refresh_code=$?
proxy_refresh_verdict="$(printf '%s' "$proxy_refresh_out" \
  | sed -n 's/^verdict=\([a-z-]*\).*/\1/p' | head -1)"
if [ "$proxy_refresh_code" != 0 ]; then
  log "proxy-env-refresh failed verdict=${proxy_refresh_verdict:-unknown} (old proxy.env kept)"
fi

# Session-bound flag wiring (2026-12-22): guardian-check reads
# MB_SESSION_BOUND from its environment only, and hook callers do
# not source the env file, so a flag set only in ENV_FILE never
# landed on the automatic chain. Whitelist-parse that single key
# from ENV_FILE as data (never source/execute the file; only the
# exact value 1 is trusted, last occurrence wins like systemd
# EnvironmentFile). An explicitly set caller env wins over the
# file, including an explicit non-1 opt-out.
SESSION_BOUND="${MB_SESSION_BOUND-}"
if [ -z "${MB_SESSION_BOUND+x}" ] && [ -f "$ENV_FILE" ]; then
  # Strict shape only (桃桃验收意见): the last MB_SESSION_BOUND
  # line must be exactly MB_SESSION_BOUND=1 (optional CR); quoted,
  # spaced or other values are untrusted and parse as unset.
  SESSION_BOUND="$(grep '^MB_SESSION_BOUND=' "$ENV_FILE" 2>/dev/null | tail -1 | tr -d '\r')"
  if [ "$SESSION_BOUND" = "MB_SESSION_BOUND=1" ]; then
    SESSION_BOUND=1
  else
    SESSION_BOUND=
  fi
fi
check_out="$(MB_UNIT_FILE="$UNIT_FILE" MB_UNIT_NAME="$UNIT_NAME" MB_SYSTEMCTL="$SYSTEMCTL" \
  MB_DAEMON_PING="$PING_CMD" MB_DAEMON_STATUS_CMD="$STATUS_CMD" \
  MB_SESSION_BOUND="$SESSION_BOUND" \
  bash "$REPO/deploy/guardian-check.sh" 2>&1)"; check_code=$?
echo "$check_out"
takeover=0; queue_before=-; guardian_source_before=-
case "$check_code" in
  0)
    # Daemon healthy is not the whole loop: a wiped companion
    # timer stays dead unless restored here (2026-12-23 14:49).
    if ensure_companions; then
      _proxy_file="${MB_PROXY_ENV_FILE:-${MB_PROXY_ENV:-$HOME/.muse-bridge/proxy.env}}"
      _proxy_max="${MB_PROXY_MAX_AGE_S:-900}"
      case "$_proxy_max" in ''|*[!0-9]*) _proxy_max=900 ;; esac
      if [ -f "$_proxy_file" ]; then
        _proxy_age=$(( $(date +%s) - $(stat -c %Y "$_proxy_file" 2>/dev/null || echo 0) ))
        echo "proxy_age_s=$_proxy_age proxy_refresh=${proxy_refresh_verdict:-unknown}"
        if [ "$_proxy_age" -gt "$_proxy_max" ] \
           && [ "$proxy_refresh_verdict" != "refreshed" ] \
           && [ "$proxy_refresh_verdict" != "unchanged" ]; then
          log "proxy.env stale: age=${_proxy_age}s > max=${_proxy_max}s (refresh failing?)"
          echo "verdict=report-human"; exit 20
        fi
      else
        echo "proxy_age_s=-"
      fi
      rm -f "$FAILED_FILE"
      echo "verdict=ok"; exit 0
    fi
    log "daemon ok but companion restore failed: $check_out"
    echo "verdict=report-human"; exit 20 ;;
  20)
    log "guardian-check report-human, no reinstall attempted: $check_out"
    echo "verdict=report-human"; exit 20 ;;
  10) ;;
  30)
    takeover=1
    queue_before="$(printf '%s' "$check_out" \
      | sed -n 's/.*queue_remaining=\([0-9-][0-9-]*\).*/\1/p' | head -1)"
    guardian_source_before="$(printf '%s' "$check_out" \
      | sed -n 's/.*guardian_source=\([A-Za-z-]*\).*/\1/p' | head -1)"
    [ -n "$queue_before" ] || queue_before=-
    [ -n "$guardian_source_before" ] || guardian_source_before=-
    log "takeover: unit_missing=1 manual_supervisor=1 guardian_source_before=$guardian_source_before queue_before=$queue_before reason=unit-missing-manual-supervisor" ;;
  40)
    # Session-bound: explicitly do not reinstall/takeover. Not a
    # failure — no failed marker, caller falls back to manual.
    log "guardian-check session-bound, no reinstall attempted: $check_out"
    echo "verdict=session-bound"; exit 40 ;;
  2)
    # Config/env error: no marker burned, fix config and retry.
    echo "verdict=env-error"; exit 2 ;;
  *)
    log "guardian-check unexpected exit $check_code: $check_out"
    echo "verdict=report-human"; exit 20 ;;
esac

# Failure circuit-breaker (guardrail 4): one attempt per incident.
if [ -f "$FAILED_FILE" ]; then
  log "reinstall-needed but failed marker present, not retrying (human: fix, then remove $FAILED_FILE)"
  echo "verdict=report-human"; exit 20
fi
manual_stopped=0; unit_rendered=0; enable_attempted=0; gap_start=0
# Takeover rollback (batch 1 case 3): restore the pre-takeover
# state exactly — remove the unit file this run created (it did
# not exist before; leaving it would flip the next check to
# present-but-inactive report-human and wedge retries) and, if
# the manual supervisor was already stopped, restart the manual
# fallback so the daemon is never naked. If manual was never
# stopped it still owns the daemon: no fallback, no enable.
rollback_takeover() {
  [ "$takeover" = 1 ] || return 0
  if [ "$enable_attempted" = 1 ]; then
    "$SYSTEMCTL" disable --now "$UNIT_NAME" >>"$LOG_FILE" 2>&1 \
      || log "rollback: systemctl disable --now failed (continuing)"
  fi
  if [ "$unit_rendered" = 1 ]; then
    rm -f "$UNIT_FILE" \
      && log "rollback: removed unit file created by this run: $UNIT_FILE" \
      || log "rollback: could not remove $UNIT_FILE"
    "$SYSTEMCTL" daemon-reload >>"$LOG_FILE" 2>&1 || true
  fi
  if [ "$manual_stopped" = 1 ]; then
    _fallback="${MB_FALLBACK_START_CMD:-${NODE_BIN:-node} $REPO/deploy/manual-fallback-start.js}"
    if MB_ENV_FILE="$ENV_FILE" MB_STATE_DIR="$STATE_DIR" \
         eval "$_fallback" >>"$LOG_FILE" 2>&1; then
      log "rollback: manual fallback restarted (queue_before=$queue_before)"
    else
      log "rollback: MANUAL FALLBACK RESTART FAILED — daemon may be down, human needed now"
    fi
  else
    log "rollback: manual supervisor untouched, still owns daemon"
  fi
}
fail() {
  log "reinstall FAILED: $*"
  rollback_takeover
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" > "$FAILED_FILE"
  echo "verdict=report-human"; exit 20
}

[ -f "$ENV_FILE" ] || fail "home env file missing: $ENV_FILE"
# Env holds the private topic: a group/other-readable regular file
# is tightened to 0600 (content never read/printed); a symlink is
# only reported, never chmodded through to a possibly shared target.
if [ -L "$ENV_FILE" ]; then
  if [ -n "$(find "$ENV_FILE" -perm /077 2>/dev/null)" ]; then
    log "env file is a symlink with group/other-readable target; not chmodding through symlink: $ENV_FILE"
  fi
elif [ -n "$(find "$ENV_FILE" -perm /077 2>/dev/null)" ]; then
  chmod 600 "$ENV_FILE" && log "env file permissions tightened to 0600: $ENV_FILE" \
    || log "env file chmod 600 failed: $ENV_FILE"
fi
NODE_BIN="${MB_NODE_BIN:-$(command -v node || true)}"
# Node must be an absolute-path regular executable file, version
# >=18 (probe bounded): a directory passes -x and a relative path
# renders a crash-looping unit. This is an env error (exit 2, no
# failed marker) so fixing MB_NODE_BIN lets the next trigger retry.
node_ok=1
case "$NODE_BIN" in /*) ;; *) node_ok=0 ;; esac
if [ "$node_ok" = 1 ] && { [ ! -f "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; }; then node_ok=0; fi
if [ "$node_ok" = 1 ]; then
  if command -v timeout >/dev/null 2>&1; then
    _major="$(timeout 5 "$NODE_BIN" -p 'process.versions.node.split(".")[0]' 2>/dev/null || true)"
  else
    _major="$("$NODE_BIN" -p 'process.versions.node.split(".")[0]' 2>/dev/null || true)"
  fi
  case "$_major" in ''|*[!0-9]*) node_ok=0 ;; *) [ "$_major" -ge 18 ] || node_ok=0 ;; esac
fi
if [ "$node_ok" != 1 ]; then
  log "MB_NODE_BIN invalid (need absolute path to Node >=18 regular executable); env error, no marker"
  echo "错误：MB_NODE_BIN 须为 Node ≥18 的绝对路径普通可执行文件" >&2
  echo "verdict=env-error"; exit 2
fi
PROXY_ENV_FILE="${MB_PROXY_ENV_FILE:-${MB_PROXY_ENV:-$HOME/.muse-bridge/proxy.env}}"
for _p in "$REPO" "$HOME" "$NODE_BIN" "$ENV_FILE" "$PROXY_ENV_FILE" "$STATE_DIR" "$UNIT_FILE"; do
  case "$_p" in *'|'*|*'&'*|*'\'*|*'%'*|*' '*|*'"'*|*';'*|*$'\n'*|*$'\r'*|*$'\t'*)
    fail "path contains characters unsafe to render: $_p" ;;
  esac
done

UNIT_DIR="$(dirname "$UNIT_FILE")"
mkdir -p "$UNIT_DIR" || fail "cannot create unit dir $UNIT_DIR"
_tmp="$(mktemp "$UNIT_DIR/.$UNIT_NAME.XXXXXX")" || fail "mktemp in $UNIT_DIR failed"
trap 'rm -f "$_tmp"' EXIT
# Render the canonical template as a *system* unit: absolute paths,
# home env file, WantedBy=multi-user.target (template ships the
# user-unit default.target).
sed -e "s|%h/workspace/muse-bridge-repo|$REPO|g" \
    -e "s|/usr/bin/node|$NODE_BIN|" \
    -e "s|__MB_ENV_FILE__|$ENV_FILE|" \
    -e "s|__MB_PROXY_ENV_FILE__|$PROXY_ENV_FILE|" \
    -e "s|__MB_STATE_DIR__|$STATE_DIR|g" \
    -e "s|WantedBy=default.target|WantedBy=multi-user.target|" \
    "$REPO/deploy/muse-bridge.service" > "$_tmp" || fail "unit render failed"
mv "$_tmp" "$UNIT_FILE" || fail "cannot write unit file $UNIT_FILE"
trap - EXIT
unit_rendered=1
log "unit rendered from repo template to $UNIT_FILE (env $ENV_FILE)"

"$SYSTEMCTL" daemon-reload >>"$LOG_FILE" 2>&1 || fail "systemctl daemon-reload failed"
if [ "$takeover" = 1 ]; then
  # Prepare-then-stop: everything above ran while the manual
  # supervisor kept the daemon online; the disconnect gap starts
  # here and is bounded by STOP_TIMEOUT_S + verify timeout. The
  # outbox queue file is never touched — the unit daemon loads
  # the same queue from the same env/keysDir (queue_before logged
  # above, queue_after at verification).
  log "takeover: unit prepared, stopping manual supervisor (queue_before=$queue_before)"
  gap_start="$(date +%s)"
  eval "$STOP_CMD" >>"$LOG_FILE" 2>&1 \
    || log "takeover: stop command exited non-zero, waiting for ping to die anyway"
  _stop_deadline=$(( gap_start + STOP_TIMEOUT_S ))
  while eval "$PING_CMD" >/dev/null 2>&1; do
    _remaining=$(( _stop_deadline - $(date +%s) ))
    if [ "$_remaining" -le 0 ]; then
      fail "takeover stop timeout after ${STOP_TIMEOUT_S}s: manual daemon still responding, unit NOT enabled (no double daemon)"
    fi
    if [ "$POLL_S" -gt 0 ] && [ "$POLL_S" -lt "$_remaining" ]; then
      sleep "$POLL_S"
    elif [ "$POLL_S" -gt 0 ]; then sleep "$_remaining";
    else sleep 0.2; fi
  done
  # Ping death precedes supervisor exit by a beat: if the unit's
  # supervise starts while the manual supervisor still holds the
  # supervisor lock it exits 0 and Restart=on-failure never
  # revives it. Wait (bounded) for a live supervise lock holder
  # to release; a stale/reused-pid lock does not block.
  _sup_lock="${MB_SUPERVISOR_LOCK:-$HOME/.muse-bridge/daemon-supervisor.lock}"
  _lock_deadline=$(( $(date +%s) + STOP_TIMEOUT_S ))
  while [ -f "$_sup_lock" ]; do
    _holder="$(cat "$_sup_lock" 2>/dev/null || true)"
    # Lock shape: legacy pid, current pid:startTicks (daemon.js).
    case "$_holder" in ''|*[!0-9:]*|:*|*:*:*|*:) break ;; esac
    _pid="${_holder%%:*}"; _ticks=""
    case "$_holder" in *:*) _ticks="${_holder#*:}" ;; esac
    # pid 0 (or all-zero) is never a holder: kill -0 0 probes the
    # caller's process group. Same rejection as daemon.js
    # parseLockHolder (pid <= 0); a corrupt lock must not block.
    case "$_pid" in *[!0]*) ;; *) break ;; esac
    kill -0 "$_pid" 2>/dev/null || break
    if [ -r "/proc/$_pid/cmdline" ] \
       && ! tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null \
            | grep -q 'daemon.js supervise'; then break; fi
    # Reused pid (start ticks differ): stale lock, does not block —
    # same discrimination as daemon.js acquirePidLock.
    if [ -n "$_ticks" ] && [ -r "/proc/$_pid/stat" ]; then
      _now_ticks="$(sed 's/^.*) //' "/proc/$_pid/stat" 2>/dev/null \
        | awk '{print $20}')"
      if [ -n "$_now_ticks" ] && [ "$_now_ticks" != "$_ticks" ]; then
        break
      fi
    fi
    [ "$(date +%s)" -ge "$_lock_deadline" ] && break
    sleep 0.2
  done
  manual_stopped=1
  log "takeover: manual supervisor stopped, enabling unit immediately"
fi
# connectedSince freshness is judged against this point: unit is
# written and reloaded; anything connected earlier is not this unit.
reinstall_finished="$(date +%s)"
enable_attempted=1
"$SYSTEMCTL" enable --now "$UNIT_NAME" >>"$LOG_FILE" 2>&1 \
  || fail "systemctl enable --now "$UNIT_NAME" failed"
log "systemctl enable --now done, verifying (poll ${POLL_S}s, timeout ${TIMEOUT_S}s)"

# Verify the union of both check sets (guardrails 4-6): unit active,
# daemon socket responds, connectedSince after reinstall and <120s
# old, guardianSource=systemd-system as reported by the daemon
# itself (status IPC), and health brokerConnected+subscribed —
# only then is the loop closed (batch 1 case 4). Polled with a
# bounded wait; log actuals either way.
deadline=$(( $(date +%s) + TIMEOUT_S ))
last="unit_active=0 daemon_responds=0 connected=0 subscribed=0 connectedSince=- guardianSource=- queue_after=-"
while :; do
  unit_active=0
  "$SYSTEMCTL" is-active --quiet "$UNIT_NAME" 2>/dev/null && unit_active=1
  status_json="$(eval "$STATUS_CMD" 2>/dev/null)"; status_code=$?
  parsed=""
  if [ "$status_code" = 0 ] && [ -n "$status_json" ]; then
    parsed="$(printf '%s' "$status_json" | "$NODE_BIN" -e '
      let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{
        try{const r=JSON.parse(s);
          const h=r.health||{};
          console.log([r.ok===true?1:0, h.connectedSince||"-",
            r.guardianSource||"-",
            h.brokerConnected===true?1:0,
            h.subscribed===true?1:0,
            Number.isInteger(r.queueRemaining)?r.queueRemaining:"-"
            ].join(" "));
        }catch(e){console.log("0 - - 0 0 -")}
      })' 2>/dev/null)"
  fi
  set -- $parsed
  daemon_ok="${1:-0}"; connected_since="${2:--}"; guardian_source="${3:--}"
  broker_connected="${4:-0}"; subscribed="${5:-0}"; queue_after="${6:--}"
  last="unit_active=$unit_active daemon_responds=$daemon_ok connected=$broker_connected subscribed=$subscribed connectedSince=$connected_since guardianSource=$guardian_source queue_after=$queue_after"
  if [ "$unit_active" = 1 ] && [ "$daemon_ok" = 1 ] \
     && [ "$broker_connected" = 1 ] && [ "$subscribed" = 1 ] \
     && [ "$guardian_source" = "systemd-system" ] \
     && [ "$connected_since" != "-" ]; then
    cs_epoch="$(date -d "$connected_since" +%s 2>/dev/null || echo 0)"
    now="$(date +%s)"
    if [ "$cs_epoch" -ge "$reinstall_finished" ] \
       && [ $((now - cs_epoch)) -lt 120 ] && [ "$cs_epoch" -le "$now" ]; then
      gap_s=-
      [ "$takeover" = 1 ] && gap_s=$(( now - gap_start ))
      if ! ensure_companions; then
        log "daemon reinstall verified but companion restore failed: $last"
        echo "$last"
        echo "verdict=report-human"; exit 20
      fi
      log "reinstall verified: $last takeover=$takeover queue_before=$queue_before gap_s=$gap_s"
      printf '%s host replacement recovered, guardian reinstalled and verified: %s takeover=%s queue_before=%s gap_s=%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$last" "$takeover" \
        "$queue_before" "$gap_s" > "$PENDING_FILE"
      rm -f "$FAILED_FILE"
      echo "$last"
      echo "verdict=reinstalled"; exit 0
    fi
  fi
  _remaining=$(( deadline - $(date +%s) ))
  [ "$_remaining" -le 0 ] && break
  # Never sleep past the deadline (POLL=0 keeps busy-poll semantics).
  if [ "$POLL_S" -lt "$_remaining" ]; then sleep "$POLL_S"; else sleep "$_remaining"; fi
done
log "verification timed out after ${TIMEOUT_S}s: $last"
fail "post-reinstall verification failed: $last (log: $LOG_FILE)"
