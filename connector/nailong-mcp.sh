#!/bin/bash
# Nailong Password MCP 一键入口（修 v0.1 调不了：文档命令缺 --agent、没建库、没解锁）
# 用法: nailong-mcp.sh   （stdio MCP，reveal 恒拒）
# 环境变量可选: NAILONG_VAULT 保险库目录(默认 ~/.symvault)
#               NAILONG_AGENT agent名(默认 cli，init 时自动建的)
#               SYMVAULT_BIN  symvault 二进制路径
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="${SYMVAULT_BIN:-}"
if [ -z "$BIN" ]; then
  for c in "$DIR/../target/release/symvault" "$DIR/../target/debug/symvault" \
           "$DIR/../../Nailong_Password/target/release/symvault" \
           "$DIR/../../Nailong_Password/target/debug/symvault" \
           "$HOME/workspace/Nailong_Password/target/release/symvault" \
           "$HOME/workspace/Nailong_Password/target/debug/symvault" \
           "$(command -v symvault || true)"; do
    if [ -n "$c" ] && [ -x "$c" ]; then BIN="$c"; break; fi
  done
fi
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
  echo "找不到 symvault 二进制。先构建: cd ~/workspace/Nailong_Password && cargo build" >&2; exit 1
fi
VAULT="${NAILONG_VAULT:-$HOME/.symvault}"
AGENT="${NAILONG_AGENT:-cli}"
if [ ! -f "$VAULT/config.yaml" ]; then
  echo "保险库还没建: $VAULT" >&2
  echo "用户亲手建一次(自己设主密码,不要经聊天): $BIN init $VAULT --auth passphrase" >&2
  echo "建好后解锁: $BIN --vault $VAULT unlock   然后重跑本脚本" >&2
  exit 1
fi
exec python3 "$DIR/nailong-mcp-wrapper.py" -- "$BIN" mcp --stdio --agent "$AGENT" --vault "$VAULT"
