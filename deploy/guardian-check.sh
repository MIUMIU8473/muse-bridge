#!/usr/bin/env bash
# Read-only guardian verdict for hook wake-up (design agreed
# 2026-12-19; this script never reinstalls anything).
# Trigger rule: reinstall is only *considered* when the unit is
# missing/inactive AND the daemon does not respond. A non-empty
# queue or transient broker disconnect never triggers.
# Exit: 0 ok | 10 reinstall-needed | 20 report-human | 2 usage/env
# Overrides for tests: MB_UNIT_FILE, MB_UNIT_NAME (default: unit
# file basename; ends differ, e.g. muc-daemon.service), MB_SYSTEMCTL,
# MB_DAEMON_PING,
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
  echo "unit_present=$unit_present unit_active=$unit_active daemon_responds=$daemon_ok heartbeat_age_s=$hb_age"
else
  printf 'unit_present=%s unit_active=%s daemon_responds=%s heartbeat_age_s=%q\n' \
    "$unit_present" "$unit_active" "$daemon_ok" "$hb_age"
  echo "verdict=report-human"; exit 20
fi
if [ "$unit_active" = 1 ] && [ "$daemon_ok" = 1 ] && [ "$hb_age" -ge 120 ]; then
  echo "verdict=report-human"; exit 20
fi
if [ "$unit_active" = 1 ] && [ "$daemon_ok" = 1 ]; then
  echo "verdict=ok"; exit 0
fi
if [ "$unit_active" = 0 ] && [ "$daemon_ok" = 0 ]; then
  echo "verdict=reinstall-needed"; exit 10
fi
# Unit fine but daemon dead (systemd should revive; do not race it),
# or daemon alive without unit (hook fallback owns it; a switch is
# needed, not a blind reinstall that could double-start).
echo "verdict=report-human"; exit 20
