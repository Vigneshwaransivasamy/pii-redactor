#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
echo "[1/4] Building WASM core..."
( cd "$ROOT/core" && wasm-pack build --target nodejs --out-dir "$ROOT/pkg" )
echo "[2/4] Installing adapter deps..."
for d in shared pi claude-code/proxy claude-code/guard-hook; do ( cd "$ROOT/adapters/$d" 2>/dev/null && npm i --silent ) || true; done
echo "[3/4] Installing Pi extension..."
mkdir -p "$HOME/.pi/agent/extensions/pii-redactor"
cp -R "$ROOT/adapters/pi/"* "$HOME/.pi/agent/extensions/pii-redactor/"
echo "[4/4] Claude Code setup:"
echo "  Proxy (seamless):  node adapters/claude-code/proxy/server.ts    (starts proxy on 127.0.0.1:8788; override with PII_PROXY_PORT)"
echo "                     export ANTHROPIC_BASE_URL=http://127.0.0.1:8788"
echo "  Guard fallback:    add adapters/claude-code/guard-hook to a UserPromptSubmit hook (see config/claude-settings.snippet.json)"
echo "Done."
