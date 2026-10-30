#!/usr/bin/env bash
# WARDEN one-command demo.
#
#   ./run.sh              start the endpoint, then watch the clipboard
#   ./run.sh demo         start endpoint, spool demo URLs, show the verdicts
#   ./run.sh dashboard    start endpoint + agent + dashboard
#
# Everything is stdlib Python 3.11+ — no pip install, no build step.

set -euo pipefail

cd "$(dirname "$0")"

PORT="${WARDEN_PORT:-8787}"
DASH_PORT="${WARDEN_DASH_PORT:-8788}"
SECRET="${WARDEN_SECRET:-devsecret}"
MODE="${1:-run}"

PY="${PYTHON:-python3}"

cleanup() {
  if [[ -n "${ENDPOINT_PID:-}" ]] && kill -0 "$ENDPOINT_PID" 2>/dev/null; then
    kill "$ENDPOINT_PID" 2>/dev/null || true
    wait "$ENDPOINT_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

echo "WARDEN — starting analysis endpoint on :$PORT"
"$PY" -u -m endpoint.server --port "$PORT" --secret "$SECRET" &
ENDPOINT_PID=$!

# Wait for readiness rather than sleeping a fixed amount.
for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:$PORT/v1/health" >/dev/null 2>&1; then break; fi
  sleep 0.1
done

if ! curl -fsS "http://127.0.0.1:$PORT/v1/health" >/dev/null 2>&1; then
  echo "endpoint failed to start" >&2
  exit 1
fi
echo "endpoint ready."
echo

case "$MODE" in
  demo)
    # Start the agent FIRST: the spool channel only watches for NEW lines, so
    # injecting before startup would be (correctly) skipped.
    "$PY" -m warden --secret "$SECRET" --style console run --duration 14 &
    AGENT_PID=$!
    sleep 2.5
    echo "Injecting demo URLs..."
    "$PY" tools/simulate.py --demo
    echo
    wait "$AGENT_PID" || true
    ;;
  dashboard)
    "$PY" -m warden --secret "$SECRET" run --dashboard --dashboard-port "$DASH_PORT"
    ;;
  once)
    shift || true
    "$PY" -m warden --secret "$SECRET" once "${1:-http://paypa1.com/login}"
    ;;
  selftest)
    "$PY" -m warden --secret "$SECRET" selftest
    ;;
  run|*)
    "$PY" -m warden --secret "$SECRET" run
    ;;
esac
