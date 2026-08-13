#!/usr/bin/env bash
set -euo pipefail
# dry-run: script must exist, be executable, and pass shellcheck-style bash -n
test -x ./install.sh || { echo "install.sh not executable"; exit 1; }
bash -n ./install.sh || { echo "install.sh syntax error"; exit 1; }
grep -q "ANTHROPIC_BASE_URL" ./install.sh || { echo "missing proxy env guidance"; exit 1; }
grep -q "wasm-pack build" ./install.sh || { echo "missing wasm build"; exit 1; }
echo "OK"
