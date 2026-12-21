#!/usr/bin/env bash
# Argument-parsing tests for install.sh: bad --id usage must fail
# fast (before dependency install) with a clear message.
set -u
cd "$(dirname "$0")/.."
pass=0; fail=0
run_bad() { # name args...
  name="$1"; shift
  out="$(bash install.sh "$@" 2>&1)"; code=$?
  if [ "$code" = 1 ] && printf '%s' "$out" | grep -q '用法'; then
    echo "ok - $name"; pass=$((pass+1))
  else echo "FAIL - $name code=$code out=$out"; fail=$((fail+1)); fi
}
run_bad "install --id missing value" --id
run_bad "install --id empty value" --id ""
run_bad "install --id flag as value" --id --foo
run_bad "install unknown argument" --nope
run_bad "install --id repeated" --id alice --id bob
run_bad "install --id path separator" --id a/b
run_bad "install --id leading dash shape" --id .alice
# Partial key set: fail before npm, name the missing files, and
# never regenerate/overwrite the one file that exists.
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/keys"; printf 'sentinel\n' > "$TMP/keys/alice-x25519-private.pem"
out="$(MB_KEYS_DIR="$TMP/keys" bash install.sh --id alice 2>&1)"; code=$?
if [ "$code" = 1 ] && printf '%s' "$out" | grep -q '密钥残缺' \
   && printf '%s' "$out" | grep -q 'alice-ed25519-private.pem' \
   && ! printf '%s' "$out" | grep -q '安装依赖' \
   && [ "$(cat "$TMP/keys/alice-x25519-private.pem")" = sentinel ]; then
  echo "ok - install partial keys fail fast zero-mutation"; pass=$((pass+1))
else echo "FAIL - partial keys code=$code out=$out"; fail=$((fail+1)); fi
echo "install-args-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
