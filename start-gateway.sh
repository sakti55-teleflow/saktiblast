#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/gateway"
if [ -f .env ]; then set -a; source .env; set +a; fi
exec node waxum-adapter.js
