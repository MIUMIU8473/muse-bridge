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
echo "install-args-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
