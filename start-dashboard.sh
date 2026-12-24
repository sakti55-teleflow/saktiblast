#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ -f .env ]; then set -a; source .env; set +a; fi
exec gunicorn app:app --bind "0.0.0.0:${PORT:-3360}" --workers 2 --timeout 120
