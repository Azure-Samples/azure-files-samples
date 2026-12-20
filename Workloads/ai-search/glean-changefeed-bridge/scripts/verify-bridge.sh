#!/usr/bin/env bash
set -euo pipefail

: "${STORAGE_ACCOUNT:?Set STORAGE_ACCOUNT}"
: "${FILE_SHARE:?Set FILE_SHARE}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "Running keyless Entra ID dry-run against $STORAGE_ACCOUNT/$FILE_SHARE..."
DRY_RUN=true STATE_DB_PATH="${STATE_DB_PATH:-/tmp/glean_cf_verify.db}" python3 "$SCRIPT_DIR/glean_cf_sync.py"
