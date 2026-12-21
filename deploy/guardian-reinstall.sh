#!/usr/bin/env bash
# Automatic guardian reinstall on hook wake (design agreed 2026-12-19,
# deploy/README.md guardrails 1-6). Hook order matters: run this
# BEFORE any autostart fallback, or a hand-started supervisor makes
# the state "daemon alive, unit missing" (guardian-check exit 20,
# report-human / manual no-gap switch) and reinstall never triggers.
#
# Acts only on guardian-check exit 10 (unit missing/inactive AND
# daemon not responding). Exit 0 = ok / no-op / already running,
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
# MB_DAEMON_STATUS_CMD, MB_ENV_FILE, MB_STATE_DIR, MB_NODE_BIN,
# MB_VERIFY_POLL_S (default 5), MB_VERIFY_TIMEOUT_S (default 60),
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
POLL_S="${MB_VERIFY_POLL_S:-5}"
TIMEOUT_S="${MB_VERIFY_TIMEOUT_S:-60}"
for _v in "$POLL_S" "$TIMEOUT_S"; do
  case "$_v" in ''|*[!0-9]*)
    echo "错误：MB_VERIFY_POLL_S/MB_VERIFY_TIMEOUT_S 必须是非负整数" >&2; exit 2 ;;
  esac
done
# Length caps before any arithmetic (huge values overflow the
# deadline) and value caps so one sleep cannot overshoot the
# deadline and hold the lock, blocking the recovery channel.
if [ "${#POLL_S}" -gt 4 ] || [ "${#TIMEOUT_S}" -gt 5 ] \
   || [ "$((10#$POLL_S))" -gt 300 ] || [ "$((10#$TIMEOUT_S))" -gt 3600 ]; then
  echo "错误：MB_VERIFY_POLL_S 须 ≤300、MB_VERIFY_TIMEOUT_S 须 ≤3600" >&2; exit 2
fi
POLL_S=$((10#$POLL_S)); TIMEOUT_S=$((10#$TIMEOUT_S))
# Unit name/file shape (same rule as guardian-check): config
# errors exit 2 before any state dir/lock/marker is created.
if ! [[ "$UNIT_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._-]*)?\.(service|timer|socket|target|path|slice|scope|mount|automount|device|swap)$ ]]; then
  echo "错误：unit 名形状非法（须为 name[@instance].service 等 systemd unit 名）" >&2; exit 2
fi
if [ -d "$UNIT_FILE" ]; then
  echo "错误：MB_UNIT_FILE 是目录，不是 unit 文件" >&2; exit 2
fi
mkdir -p "$STATE_DIR" || { echo "错误：无法创建状态目录 $STATE_DIR" >&2; exit 2; }
LOG_FILE="$STATE_DIR/guardian-reinstall.log"
PENDING_FILE="$STATE_DIR/guardian-reinstall-pending-report.txt"
FAILED_FILE="$STATE_DIR/guardian-reinstall-failed.txt"
log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$LOG_FILE"; }

# Single-instance lock (guardrail 2): a concurrent trigger is a no-op.
exec 9>"$STATE_DIR/guardian-reinstall.lock"
if ! flock -n 9; then
  echo "verdict=already-running"; exit 0
fi

# Live proxy refresh first (every hook wake): proxy tokens rotate
# per session, proxy.env is the daemon's live source. A refresh
# failure never blocks the reinstall verdict; it is logged only,
# and the old proxy.env stays untouched on a bad value.
if ! bash "$REPO/deploy/proxy-env-refresh.sh" >/dev/null 2>&1; then
  log "proxy-env-refresh failed (old proxy.env kept)"
fi

check_out="$(MB_UNIT_FILE="$UNIT_FILE" MB_UNIT_NAME="$UNIT_NAME" MB_SYSTEMCTL="$SYSTEMCTL" \
  bash "$REPO/deploy/guardian-check.sh" 2>&1)"; check_code=$?
echo "$check_out"
case "$check_code" in
  0)
    rm -f "$FAILED_FILE"
    echo "verdict=ok"; exit 0 ;;
  20)
    log "guardian-check report-human, no reinstall attempted: $check_out"
    echo "verdict=report-human"; exit 20 ;;
  10) ;;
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
fail() {
  log "reinstall FAILED: $*"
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
for _p in "$REPO" "$HOME" "$NODE_BIN" "$ENV_FILE" "$STATE_DIR" "$UNIT_FILE"; do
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
    -e "s|__MB_STATE_DIR__|$STATE_DIR|g" \
    -e "s|WantedBy=default.target|WantedBy=multi-user.target|" \
    "$REPO/deploy/muse-bridge.service" > "$_tmp" || fail "unit render failed"
mv "$_tmp" "$UNIT_FILE" || fail "cannot write unit file $UNIT_FILE"
trap - EXIT
log "unit rendered from repo template to $UNIT_FILE (env $ENV_FILE)"

"$SYSTEMCTL" daemon-reload >>"$LOG_FILE" 2>&1 || fail "systemctl daemon-reload failed"
# connectedSince freshness is judged against this point: unit is
# written and reloaded; anything connected earlier is not this unit.
reinstall_finished="$(date +%s)"
"$SYSTEMCTL" enable --now "$UNIT_NAME" >>"$LOG_FILE" 2>&1 \
  || fail "systemctl enable --now "$UNIT_NAME" failed"
log "systemctl enable --now done, verifying (poll ${POLL_S}s, timeout ${TIMEOUT_S}s)"

# Verify the union of both check sets (guardrails 4-6): unit active,
# daemon socket responds, connectedSince after reinstall and <120s
# old, guardianSource=systemd-system as reported by the daemon
# itself (status IPC), polled with a bounded wait. Log actuals.
deadline=$(( $(date +%s) + TIMEOUT_S ))
last="unit_active=0 daemon_responds=0 connectedSince=- guardianSource=-"
while :; do
  unit_active=0
  "$SYSTEMCTL" is-active --quiet "$UNIT_NAME" 2>/dev/null && unit_active=1
  status_json="$(eval "$STATUS_CMD" 2>/dev/null)"; status_code=$?
  parsed=""
  if [ "$status_code" = 0 ] && [ -n "$status_json" ]; then
    parsed="$(printf '%s' "$status_json" | "$NODE_BIN" -e '
      let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{
        try{const r=JSON.parse(s);
          const cs=r.health&&r.health.connectedSince;
          console.log([r.ok===true?1:0, cs||"-",
            r.guardianSource||"-"].join(" "));
        }catch(e){console.log("0 - -")}
      })' 2>/dev/null)"
  fi
  set -- $parsed
  daemon_ok="${1:-0}"; connected_since="${2:--}"; guardian_source="${3:--}"
  last="unit_active=$unit_active daemon_responds=$daemon_ok connectedSince=$connected_since guardianSource=$guardian_source"
  if [ "$unit_active" = 1 ] && [ "$daemon_ok" = 1 ] \
     && [ "$guardian_source" = "systemd-system" ] \
     && [ "$connected_since" != "-" ]; then
    cs_epoch="$(date -d "$connected_since" +%s 2>/dev/null || echo 0)"
    now="$(date +%s)"
    if [ "$cs_epoch" -ge "$reinstall_finished" ] \
       && [ $((now - cs_epoch)) -lt 120 ] && [ "$cs_epoch" -le "$now" ]; then
      log "reinstall verified: $last"
      printf '%s host replacement recovered, guardian reinstalled and verified: %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$last" > "$PENDING_FILE"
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
