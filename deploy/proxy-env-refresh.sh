#!/usr/bin/env bash
# Guardian-hook live proxy refresh: copy the *current runtime*
# proxy from this process env into proxy.env, atomically, 0600.
# Measured 2026-12-22: proxy tokens rotate per exec session, so a
# static env copy goes stale and a unit daemon cannot reach the
# broker; the daemon re-reads proxy.env past its disconnect
# threshold (client/proxy-refresh.js), so this file is the live
# source the hook keeps fresh (run it on every hook wake, ~3 min).
#
# Safety: values are never printed. No proxy in env = no-op (never
# clobber a good file with an empty one). A malformed value
# (whitespace/control chars, non-http(s) scheme, unparseable) is
# refused and the old file is left untouched, so a bad value can
# never trigger a daemon rebuild onto a dead proxy. Unchanged
# content is not rewritten (mtime stays put; hash is the daemon's
# change signal, mtime churn must not fake a rotation).
# A *changed* candidate is probe-verified before it is written
# (定版 2026-12-27): a CONNECT handshake through the candidate
# toward the broker target (client/proxy-probe.js probeConnect)
# must succeed, so a shape-valid but dead/auth-rejected (407)
# value never replaces a working file. Probe failure keeps the
# old file and exits 3; the next hook wake retries. Unchanged
# candidates skip the probe (already proven in use).
# Exit: 0 refreshed/unchanged/no-op | 2 usage/env error |
# 3 candidate probe failed, old file kept.
# Overrides: MB_PROXY_ENV (default ~/.muse-bridge/proxy.env),
# MB_PROXY_PROBE=0 disables the write probe (escape hatch for
# seats whose hook context cannot reach the proxy the unit can),
# MB_PROXY_PROBE_TIMEOUT_MS (default 3000).
set -u
if [ "$#" -gt 0 ]; then
  echo "错误：proxy-env-refresh.sh 不接受参数（配置走 MB_PROXY_ENV 与现行代理环境变量）" >&2
  exit 2
fi
PROXY_FILE="${MB_PROXY_ENV:-$HOME/.muse-bridge/proxy.env}"
proxy="${HTTPS_PROXY:-${https_proxy:-}}"
if [ -z "$proxy" ]; then
  echo "verdict=no-proxy-in-env"
  exit 0
fi
# Validate shape without ever echoing the value: single line, no
# whitespace/control, http(s) URL with a host.
case "$proxy" in
  *[[:space:][:cntrl:]]*) echo "错误：现行代理值形状非法（空白/控制字符），未写入" >&2; exit 2 ;;
esac
# Value travels via env, never argv (argv is world-readable in ps).
REPO="$(cd "$(dirname "$0")/.." && pwd)"
if ! MB_PROXY_CANDIDATE="$proxy" MB_REPO="$REPO" node -e 'try{
  const u=new URL(process.env.MB_PROXY_CANDIDATE);
  if(!/^https?:$/.test(u.protocol)||!u.hostname)process.exit(1);
  // Acceptance口径: the value must construct an agent, not just
  // parse. Broker reachability is probed separately below before
  // a changed candidate is written. Missing module = URL check
  // only, never a false refusal.
  try{const r=require("module").createRequire(
      process.env.MB_REPO+"/package.json");
    new (r("https-proxy-agent").HttpsProxyAgent)(
      process.env.MB_PROXY_CANDIDATE);
  }catch(e){if(e&&e.code!=="MODULE_NOT_FOUND")process.exit(1)}
}catch(e){process.exit(1)}' 2>/dev/null; then
  echo "错误：现行代理值不是合法 http(s) URL，未写入" >&2; exit 2
fi
node_use="${NODE_USE_ENV_PROXY:-}"
case "$node_use" in
  ''|*[!0-9A-Za-z_-]*) node_use="" ;;
esac
dir="$(dirname "$PROXY_FILE")"
mkdir -p "$dir" || { echo "错误：无法创建目录 $dir" >&2; exit 2; }
tmp="$(mktemp "$dir/.proxy.env.tmp.XXXXXX")" || exit 2
trap 'rm -f "$tmp"' EXIT
{
  printf 'HTTPS_PROXY=%s\n' "$proxy"
  if [ -n "$node_use" ]; then printf 'NODE_USE_ENV_PROXY=%s\n' "$node_use"; fi
} > "$tmp"
chmod 600 "$tmp"
if [ -f "$PROXY_FILE" ] && cmp -s "$tmp" "$PROXY_FILE"; then
  # Same content: keep mtime, but still tighten perms if needed.
  chmod 600 "$PROXY_FILE" 2>/dev/null || true
  echo "verdict=unchanged"
  exit 0
fi
# Changed candidate: prove it before writing. The candidate
# travels via env, never argv; only the error class is printed.
if [ "${MB_PROXY_PROBE:-1}" != "0" ]; then
  probe_timeout="${MB_PROXY_PROBE_TIMEOUT_MS:-3000}"
  case "$probe_timeout" in ''|*[!0-9]*) probe_timeout=3000 ;; esac
  probe_class="$(MB_PROXY_CANDIDATE="$proxy" MB_REPO="$REPO" \
    MB_PROXY_PROBE_TIMEOUT_MS="$probe_timeout" node -e '
    (async () => {
      try {
        const { probeConnect } = require(
          process.env.MB_REPO + "/client/proxy-probe.js");
        const { resolveBroker } = require(
          process.env.MB_REPO + "/client/broker.js");
        const r = await probeConnect({
          proxy: process.env.MB_PROXY_CANDIDATE,
          broker: resolveBroker(process.env),
          timeoutMs: Number(process.env.MB_PROXY_PROBE_TIMEOUT_MS),
        });
        console.log(r.reachable ? "ok" : (r.errorClass || "other"));
      } catch (e) { console.log("other"); }
    })();' 2>/dev/null)"
  if [ "$probe_class" != "ok" ]; then
    echo "verdict=probe-failed error_class=${probe_class:-other}"
    exit 3
  fi
fi
mv -f "$tmp" "$PROXY_FILE" || { echo "错误：原子替换 proxy.env 失败" >&2; exit 2; }
trap - EXIT
chmod 600 "$PROXY_FILE"
echo "verdict=refreshed"
