#!/usr/bin/env bash
# Run the auto-blast worker alongside the dashboard in one Render web service.
# Keep this web service at a single instance; scaling it would create more workers.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONUNBUFFERED=1

PYTHON_BIN="${AUTO_BLAST_PYTHON:-python}"

"$PYTHON_BIN" worker_auto_blast.py &
WORKER_PID=$!

cleanup() {
  kill -TERM "$WORKER_PID" 2>/dev/null || true
  wait "$WORKER_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

if "$PYTHON_BIN" -c 'import gunicorn.app.wsgiapp' >/dev/null 2>&1; then
  GUNICORN_CMD=("$PYTHON_BIN" -m gunicorn app:app --bind "0.0.0.0:${PORT:-10000}" --workers 2 --timeout 120)
else
  # Local Windows fallback (gunicorn lacks fcntl); Render uses gunicorn.
  GUNICORN_CMD=("$PYTHON_BIN" app.py)
fi

"${GUNICORN_CMD[@]}" &
GUNICORN_PID=$!

wait -n "$GUNICORN_PID" "$WORKER_PID"