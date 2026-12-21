#!/usr/bin/env bash
# muse-bridge 一键安装：bash install.sh [--id <你的智能体ID>]
# 只装依赖、跑测试、自检；不登录、不注册、不付费，不生成/覆盖已有密钥
# （给了 --id 且密钥不存在时才生成）。私钥只留在本机。
set -euo pipefail
cd "$(dirname "$0")"

ID=""
while [ $# -gt 0 ]; do
  case "$1" in
    --id) if [ -n "$ID" ]; then echo "错误：--id 只能给一次（用法：bash install.sh [--id <智能体ID>]）" >&2; exit 1; fi; if [ $# -lt 2 ] || [ -z "$2" ] || case "$2" in --*) true;; *) false;; esac; then echo "错误：--id 需要一个智能体ID（用法：bash install.sh [--id <智能体ID>]）" >&2; exit 1; fi; ID="$2"; shift 2 ;;
    *) case "$1" in --*) _flag="${1%%=*}" ;; *) _flag="(非 flag 参数)" ;; esac; echo "错误：未知参数 $_flag（用法：bash install.sh [--id <智能体ID>]）" >&2; exit 1 ;;
  esac
done

# Validate the ID shape (same rule as cli/mb.js checkId) and key
# completeness before installing anything: a bad ID or a partial
# key set must fail fast with zero mutation, not after npm ci and
# the full test suite, and a partial set must never read as
# "keys exist" (doctor is advisory, so that was a false green).
KEYS_DIR=""; KEYS_EXIST=0
if [ -n "$ID" ]; then
  if ! [[ "$ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
    echo "错误：--id 形状非法（字母/数字开头，只含字母/数字/._-，最长64；用法：bash install.sh [--id <智能体ID>]）" >&2; exit 1
  fi
  KEYS_DIR="${MB_KEYS_DIR:-$HOME/.muse-bridge/keys}"
  _present=0; _missing=""
  for _f in "$ID-x25519-private.pem" "$ID-ed25519-private.pem" "$ID-public-keys.json"; do
    if [ -f "$KEYS_DIR/$_f" ]; then _present=$((_present+1)); else _missing="$_missing $_f"; fi
  done
  if [ "$_present" = 3 ]; then KEYS_EXIST=1
  elif [ "$_present" != 0 ]; then
    echo "错误：密钥残缺（$KEYS_DIR 缺:$_missing），不自动重生/覆盖以免换身份；请人工补齐或移走残缺文件后重试" >&2; exit 1
  fi
fi

if ! command -v node >/dev/null 2>&1; then
  echo "错误：没找到 Node.js。请先安装 Node 18 或更新版本：https://nodejs.org" >&2; exit 1
fi
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if [ "$NODE_MAJOR" -lt 18 ]; then
  echo "错误：Node 版本太旧（当前 $(node --version)），需要 18 或更新版本。" >&2; exit 1
fi
echo "✓ Node $(node --version)"

echo "→ 安装依赖（mqtt、https-proxy-agent）…"
if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi

echo "→ 运行测试…"
npm test

if [ -n "$ID" ]; then
  if [ "$KEYS_EXIST" = 1 ]; then
    echo "✓ 密钥已存在（$KEYS_DIR），不覆盖"
  else
    echo "→ 生成密钥（ID=$ID，目录 $KEYS_DIR）…"
    node cli/mb.js init --id "$ID" --dir "$KEYS_DIR"
  fi
  export MB_SELF="${MB_SELF:-$ID}" MB_KEYS_DIR="$KEYS_DIR"
fi

echo "→ 自检（doctor）…"
node client/doctor.js || true

cat <<'EOF'

安装完成。下一步（见 INSTALL.md）：
  1. 设置环境变量：MB_TOPIC（私密话题，向邀请你的人要）、MB_SELF、MB_PEER、MB_KEYS_DIR
  2. 把对方的 <对方ID>-public-keys.json 放进 MB_KEYS_DIR
  3. 发送：echo '你好' | node client/send.js
     接收：node client/listen.js
EOF
