#!/usr/bin/env bash
# Verifies Azure Files NFS 4.1 RWX binding, per-user subPath isolation, /home/shared visibility,
# and pod-local /tmp runtime/SQLite configuration on a running Zero to JupyterHub deployment.
set -euo pipefail

NAMESPACE="${JHUB_NAMESPACE:-jhub}"
PVC_NAME="${JHUB_PVC_NAME:-jupyterhub-azurefiles-shared}"

echo "==> 1. Checking PVC status in namespace '${NAMESPACE}'"
kubectl get pvc "${PVC_NAME}" -n "${NAMESPACE}"

echo "==> 2. Checking JupyterHub hub & proxy pods"
kubectl get pods -n "${NAMESPACE}" -l "app=jupyterhub" -o wide

USER_PODS=($(kubectl get pods -n "${NAMESPACE}" -l "component=singleuser-server" -o jsonpath='{.items[*].metadata.name}'))
if [ "${#USER_PODS[@]}" -eq 0 ]; then
  echo "No active user pods found yet. Port-forward svc/proxy-public and sign in as at least one user, then re-run this script."
  exit 0
fi

echo "==> 3. Verifying mounts & local /tmp env vars on active user pod(s): ${USER_PODS[*]}"
for pod in "${USER_PODS[@]}"; do
  echo "--- Pod: ${pod} ---"
  kubectl exec -n "${NAMESPACE}" "${pod}" -- sh -c '
    echo "Node/Host: $(hostname) | UID=$(id -u) GID=$(id -g)"
    echo "JUPYTER_RUNTIME_DIR=${JUPYTER_RUNTIME_DIR:-<unset>}"
    echo "IPYTHONDIR=${IPYTHONDIR:-<unset>}"
    echo "PIP_CACHE_DIR=${PIP_CACHE_DIR:-<unset>}"
    df -h /home/jovyan /home/shared /tmp | awk "NR==1 || /home|tmp/"
  '
done

if [ "${#USER_PODS[@]}" -ge 2 ]; then
  POD_A="${USER_PODS[0]}"
  POD_B="${USER_PODS[1]}"
  TOKEN="shared-check-$(date +%s)"
  echo "==> 4. Verifying cross-pod /home/shared visibility & /home/jovyan subPath isolation (${POD_A} <-> ${POD_B})"
  kubectl exec -n "${NAMESPACE}" "${POD_A}" -- sh -c "echo '${TOKEN}' > /home/shared/.verify_shared && echo 'private-a' > /home/jovyan/.verify_private_a"
  READ_B=$(kubectl exec -n "${NAMESPACE}" "${POD_B}" -- cat /home/shared/.verify_shared)
  PRIV_LEAK=$(kubectl exec -n "${NAMESPACE}" "${POD_B}" -- sh -c "[ -f /home/jovyan/.verify_private_a ] && echo LEAK || echo ISOLATED")
  kubectl exec -n "${NAMESPACE}" "${POD_A}" -- rm -f /home/shared/.verify_shared /home/jovyan/.verify_private_a
  echo "Shared read from ${POD_B}: ${READ_B} (expected ${TOKEN})"
  echo "Private home isolation on ${POD_B}: ${PRIV_LEAK} (expected ISOLATED)"
  [ "${READ_B}" = "${TOKEN}" ] && [ "${PRIV_LEAK}" = "ISOLATED" ] && echo "PASS: All storage checks succeeded!"
fi