#!/usr/bin/env bash
set -euo pipefail

ELASTIC_URL="${1:?Usage: ./verify-sync.sh <ELASTIC_URL> <ELASTIC_INDEX>}"
ELASTIC_INDEX="${2:-azurefiles-search}"

echo "Checking Elasticsearch health at $ELASTIC_URL..."
curl -fsS "$ELASTIC_URL/_cluster/health?pretty"

echo ""
echo "Document count in index '$ELASTIC_INDEX':"
curl -fsS "$ELASTIC_URL/$ELASTIC_INDEX/_count?pretty"

echo ""
echo "Latest 5 indexed Azure Files documents:"
curl -fsS "$ELASTIC_URL/$ELASTIC_INDEX/_search?size=5&sort=updated_at:desc&_source=file_id,path,last_reason,acl_refresh_required&pretty"
