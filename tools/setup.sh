#!/usr/bin/env bash
# Install Python dependencies and the tools pinned in tools/lock.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MIRROR=""
SKIP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --mirror) MIRROR="${2:-}"; shift 2 ;;
    --mirror=*) MIRROR="${1#--mirror=}"; shift ;;
    --skip-tools) SKIP=1; shift ;;
    -h|--help)
      echo "用法: bash tools/setup.sh [--mirror <GitHub 加速地址>] [--skip-tools]"
      exit 0 ;;
    *) echo "不认识的参数：$1" >&2; exit 2 ;;
  esac
done

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "需要 Python 3.11+：https://www.python.org/downloads/" >&2
  exit 1
fi
if ! "$PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "Python 版本太旧，需要 3.11 或更高：https://www.python.org/downloads/" >&2
  exit 1
fi
if ! command -v node >/dev/null 2>&1; then
  echo "需要 Node.js 18+：https://nodejs.org/ （dsh 和对话功能要用）" >&2
  exit 1
fi
if ! node -e 'process.exit(parseInt(process.versions.node.split(".")[0], 10) >= 18 ? 0 : 1)'; then
  echo "Node.js 版本太旧，需要 18 或更高：https://nodejs.org/" >&2
  exit 1
fi

echo "安装 Python 依赖…"
"$PY" -m pip install -r requirements.txt

if [ "$SKIP" -eq 1 ]; then
  "$PY" tools/install.py --check-only
else
  args=(tools/install.py)
  [ -n "$MIRROR" ] && args+=(--mirror "$MIRROR")
  "$PY" "${args[@]}"
fi
