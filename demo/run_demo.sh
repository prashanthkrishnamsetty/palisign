#!/usr/bin/env bash
# One-command demo: builds, starts the server on loopback with a fresh
# admin API key, runs the scenarios, verifies the evidence log against the
# signed head, then stops the server.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT=${PORT:-8400}
BIN=${PALISIGN_BIN:-target/release/palisign}
[ -x "$BIN" ] || cargo build --release --locked

work=$(mktemp -d)
SERVER_PID=
cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

rm -f evidence.log evidence-head.json

keyout=$("$BIN" apikey new --name demo --scope admin)
API_KEY=$(printf '%s\n' "$keyout" | sed -n 's/^key (shown once, store it as a secret): //p')
printf '%s\n' "$keyout" | sed -n 's/^keys-file line: //p' > "$work/api-keys"

PALISIGN_API_KEYS_FILE="$work/api-keys" \
PALISIGN_EVIDENCE_KEY="$work/evidence.key" \
PALISIGN_REGISTRY_STATE="$work/registry-state.json" \
PALISIGN_ORIGINS="http://127.0.0.1:$PORT,http://localhost:$PORT" \
  "$BIN" serve --bind "127.0.0.1:$PORT" > "$work/server.log" 2>&1 &
SERVER_PID=$!

healthy=
for _ in $(seq 1 50); do
  if curl -s "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then healthy=1; break; fi
  sleep 0.2
done
if [ -z "$healthy" ]; then
  echo "server did not start; its output:" >&2
  cat "$work/server.log" >&2
  exit 1
fi

if ! PALISIGN_DEMO_API_KEY="$API_KEY" "$BIN" demo --base-url "http://127.0.0.1:$PORT"; then
  echo "demo failed; server output:" >&2
  tail -20 "$work/server.log" >&2
  exit 1
fi

echo
PUBKEY=$(sed -n 's/^evidence public key: //p' "$work/server.log")
# `=` form: a base64url key can start with "-", which would read as a flag
"$BIN" evidence verify evidence.log --anchor evidence-head.json --public-key="$PUBKEY"
