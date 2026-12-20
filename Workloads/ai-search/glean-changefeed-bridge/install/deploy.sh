#!/usr/bin/env bash
set -euo pipefail

: "${RESOURCE_GROUP:?Set RESOURCE_GROUP}"
: "${STORAGE_ACCOUNT:?Set STORAGE_ACCOUNT}"
: "${FILE_SHARE:?Set FILE_SHARE}"
: "${GLEAN_SERVER_URL:?Set GLEAN_SERVER_URL}"
: "${GLEAN_DATASOURCE:=azurefiles_cf}"
: "${MANAGED_IDENTITY_CLIENT_ID:?Set MANAGED_IDENTITY_CLIENT_ID}"
: "${MANAGED_IDENTITY_PRINCIPAL_ID:?Set MANAGED_IDENTITY_PRINCIPAL_ID}"
: "${BRIDGE_IMAGE:?Set BRIDGE_IMAGE}"

SCOPE=$(az storage account show -g "$RESOURCE_GROUP" -n "$STORAGE_ACCOUNT" --query id -o tsv)

echo "1. Assigning the three required read-only Entra ID RBAC roles on $STORAGE_ACCOUNT..."
for ROLE in "Reader" "Storage File Data Privileged Reader" "Storage Blob Data Reader"; do
  az role assignment create \
    --assignee-object-id "$MANAGED_IDENTITY_PRINCIPAL_ID" \
    --assignee-principal-type ServicePrincipal \
    --role "$ROLE" \
    --scope "$SCOPE" >/dev/null
  echo "   Assigned: $ROLE"
done

echo "2. Rendering and applying Keyless Glean Bridge AKS CronJob..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
envsubst < "$SCRIPT_DIR/glean-cf-cronjob.yaml" | kubectl apply -f -

echo "Done. Confirm secret 'glean-indexing-auth' exists in namespace 'glean-changefeed', then trigger a test run:"
echo "  kubectl -n glean-changefeed create job --from=cronjob/glean-changefeed-bridge manual-test-1"
