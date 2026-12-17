#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
python3 "$SCRIPT_DIR/run_vmlab_eval.py" "$@"
python3 "$SCRIPT_DIR/analyze_vmlab.py"
