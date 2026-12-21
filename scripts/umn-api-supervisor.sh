#!/usr/bin/env bash
# Keep the Admin API process under a tiny supervisor so transactional DASHBIRD
# updates can request a clean interpreter replacement without losing port 8787.
set +e
HOST="${1:-127.0.0.1}"
PORT="${2:-8787}"
CHILD_PID=""

stop_child() {
  if [ -n "$CHILD_PID" ]; then
    kill "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
    CHILD_PID=""
  fi
}
trap 'stop_child; exit 0' TERM INT HUP

while true; do
  python server/umn_api.py --host "$HOST" --port "$PORT" &
  CHILD_PID=$!
  wait "$CHILD_PID"
  STATUS=$?
  CHILD_PID=""
  if [ "$STATUS" -ne 75 ]; then
    echo "[UMN Admin API supervisor] API exited unexpectedly with status $STATUS; supervisor will stop."
    exit "$STATUS"
  fi
  echo "[UMN Admin API supervisor] DASHBIRD requested a controlled API restart; waiting for port release."
  sleep 1
done
