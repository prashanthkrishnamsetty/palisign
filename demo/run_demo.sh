#!/usr/bin/env bash
# One-command demo: starts the server, runs the five agent scenarios,
# verifies the evidence chain, then shuts the server down.
set -euo pipefail
cd "$(dirname "$0")/.."

PYTHON=${PYTHON:-.venv/bin/python}
PORT=${PORT:-8400}

rm -f evidence.log

"$PYTHON" -m uvicorn palisign.server:app --port "$PORT" --log-level warning &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 30); do
  curl -s "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break
  sleep 0.3
done

"$PYTHON" demo/agent.py "http://127.0.0.1:$PORT"

echo
"$PYTHON" -m palisign.evidence evidence.log
