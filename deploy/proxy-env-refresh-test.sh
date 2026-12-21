#!/usr/bin/env bash
# Tests for proxy-env-refresh.sh: atomic 0600, unchanged keeps
# mtime, bad value refused (old file kept), no proxy = no clobber,
# value never printed.
set -u
cd "$(dirname "$0")/.."
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
F="$TMP/proxy.env"; pass=0; fail=0
ok() { if [ "$2" = 0 ]; then echo "ok - $1"; pass=$((pass+1));
  else echo "FAIL - $1"; fail=$((fail+1)); fi; }

out="$(MB_PROXY_ENV="$F" HTTPS_PROXY="http://127.0.0.1:18080" \
  NODE_USE_ENV_PROXY=1 bash deploy/proxy-env-refresh.sh)"; code=$?
[ "$code" = 0 ] && [ "$out" = "verdict=refreshed" ] && \
  grep -q '^HTTPS_PROXY=http://127.0.0.1:18080$' "$F" && \
  grep -q '^NODE_USE_ENV_PROXY=1$' "$F" && \
  [ "$(stat -c %a "$F")" = 600 ]; ok "refresh writes atomic 0600" $?

m1="$(stat -c %Y "$F")"; sleep 1
out="$(MB_PROXY_ENV="$F" HTTPS_PROXY="http://127.0.0.1:18080" \
  NODE_USE_ENV_PROXY=1 bash deploy/proxy-env-refresh.sh)"
[ "$out" = "verdict=unchanged" ] && [ "$(stat -c %Y "$F")" = "$m1" ]
ok "unchanged keeps mtime" $?

out="$(env -u NODE_USE_ENV_PROXY MB_PROXY_ENV="$F" HTTPS_PROXY="http://127.0.0.1:19090" \
  bash deploy/proxy-env-refresh.sh)"
[ "$out" = "verdict=refreshed" ] && \
  grep -q ':19090$' "$F" && ! grep -q NODE_USE_ENV_PROXY "$F"
ok "rotation rewrites, stale keys dropped" $?

cp "$F" "$TMP/before"
out="$(MB_PROXY_ENV="$F" HTTPS_PROXY="not a url" \
  bash deploy/proxy-env-refresh.sh 2>&1)"; code=$?
[ "$code" = 2 ] && cmp -s "$F" "$TMP/before" && \
  ! printf '%s' "$out" | grep -q 'not a url'
ok "bad value refused, old kept, value not printed" $?

out="$(MB_PROXY_ENV="$F" HTTPS_PROXY="ftp://127.0.0.1:21" \
  bash deploy/proxy-env-refresh.sh 2>/dev/null)"; code=$?
[ "$code" = 2 ] && cmp -s "$F" "$TMP/before"
ok "non-http scheme refused" $?

out="$(MB_PROXY_ENV="$F" HTTPS_PROXY="" https_proxy="" \
  bash deploy/proxy-env-refresh.sh)"; code=$?
[ "$code" = 0 ] && [ "$out" = "verdict=no-proxy-in-env" ] && \
  cmp -s "$F" "$TMP/before"
ok "no proxy in env never clobbers" $?

out="$(env -u HTTPS_PROXY -u NODE_USE_ENV_PROXY MB_PROXY_ENV="$TMP/sub/proxy.env" \
  https_proxy="http://127.0.0.1:18081" \
  bash deploy/proxy-env-refresh.sh)"
[ "$out" = "verdict=refreshed" ] && \
  grep -q '^HTTPS_PROXY=http://127.0.0.1:18081$' "$TMP/sub/proxy.env"
ok "lowercase https_proxy folded, dir created" $?

MB_PROXY_ENV="$F" bash deploy/proxy-env-refresh.sh extra 2>/dev/null
[ "$?" = 2 ]; ok "args refused" $?

echo "proxy-env-refresh-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
