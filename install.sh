#!/usr/bin/env bash
set -euo pipefail
REPO="$(cd "$(dirname "$0")" && pwd)"
if ! command -v wasm-pack >/dev/null 2>&1; then
  command -v cargo >/dev/null 2>&1 || { echo "Rust toolchain required: https://rustup.rs" >&2; exit 1; }
  echo "Installing wasm-pack..."
  cargo install wasm-pack --locked
fi
echo "[1/4] Building WASM core..."
( cd "$REPO/core" && wasm-pack build --target nodejs --out-dir "$REPO/pkg" )
echo "[2/4] Installing adapter deps..."
for d in shared pi claude-code/proxy claude-code/guard-hook; do ( cd "$REPO/adapters/$d" && npm i ); done
echo "[3/4] Installing Pi extension..."
EXT_DIR="$HOME/.pi/agent/extensions"
mkdir -p "$EXT_DIR"
if [ -e "$EXT_DIR/pii-redactor" ] && [ ! -L "$EXT_DIR/pii-redactor" ]; then
  rm -rf "$EXT_DIR/pii-redactor"
fi
ln -sfn "$REPO" "$EXT_DIR/pii-redactor"
echo "  Linked $EXT_DIR/pii-redactor -> $REPO"
echo "  Keep this checkout in place for the extension to work; re-running install re-points the symlink."
echo "[4/4] Claude Code setup:"
echo "  Proxy (seamless):  node adapters/claude-code/proxy/server.ts    (starts proxy on 127.0.0.1:8788; override with PII_PROXY_PORT)"
echo "                     export ANTHROPIC_BASE_URL=http://127.0.0.1:8788"
echo "  Guard fallback:    add adapters/claude-code/guard-hook to a UserPromptSubmit hook (see config/claude-settings.snippet.json)"
echo "Done."
