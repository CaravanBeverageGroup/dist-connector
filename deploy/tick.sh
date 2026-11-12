#!/usr/bin/env bash
# ==============================================================================
# CBG Data Exchange Connector — Periodic Tick Script
# Acquires an exclusive lock, pulls the latest signed container image,
# and runs a single connector check/export job.
# ==============================================================================
set -euo pipefail

DEPLOY_DIR="${DEPLOY_DIR:-/opt/cbg-connector}"
LOCK_FILE="${LOCK_FILE:-/var/lock/cbg-connector.lock}"

mkdir -p "$(dirname "$LOCK_FILE")" /var/lib/cbg-connector

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    echo "[cbg-connector] Previous run is still active, skipping tick."
    exit 0
fi

cd "$DEPLOY_DIR"

# Pull latest image quietly (ignore transient registry errors so cached image still runs)
docker compose pull -q connector || true

# Run a single connector job with a hard 2-hour timeout
timeout --signal=TERM --kill-after=30s 2h docker compose run --rm connector
