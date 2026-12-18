#!/bin/bash
# 用法: test/run-e2e.sh [mitm|direct] [丢包百分比]    需要 root + /dev/net/tun（Linux）
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
export WORK="${WORK:-$(mktemp -d)}"
export READY_FILE="$WORK/ready"
export TEST_SCRIPT="${TEST_SCRIPT:-$HERE/e2e.sh}"
export MODE="${1:-mitm}"
export LOSS="${2:-0}"
OUT="$WORK/classes"; mkdir -p "$OUT"
javac -nowarn -source 8 -target 8 -Xlint:-options -d "$OUT" "$ROOT"/app/src/main/java/com/fastgithub/core/*.java "$HERE/E2E.java" 2>&1 | grep -v "Picked up" || true
echo "工作目录: $WORK"
python3 "$HERE/tunbridge.py" java -cp "$OUT" E2E "$WORK" "$READY_FILE" "${1:-mitm}" "${2:-0}" 2> "$WORK/engine.log"
RC=$?
echo "--- 引擎日志(末尾) ---"; tail -15 "$WORK/engine.log"
exit $RC
