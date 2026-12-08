#!/bin/sh
set -eu

# Ensure persistent data directories exist
mkdir -p "${OSINT_DATA_DIR:-/data}/evidence"

# Sync optional free-tier API keys into BBOT secrets.yml (0600)
python /app/sync_bbot_secrets.py || true

exec uvicorn server:app \
  --host "${OSINT_HOST:-0.0.0.0}" \
  --port "${OSINT_PORT:-8790}" \
  --proxy-headers
