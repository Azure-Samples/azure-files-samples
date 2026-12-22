# Convert shared documents with Docling on AKS using Azure Files

Two CPU workers on separate Azure Kubernetes Service (AKS) nodes read HTML and Markdown directly from one Azure Files SSD SMB share. They publish JSON containing Markdown, structured Docling output, source hash, and converter versions to a second share. A new process can reuse completed records without local state. This is document preparation for retrieval, not a search index or a chatbot.

Use only the generated test data. The [converter](scripts/ingest.py) partitions numbered files between workers, reads every input on every pass, and skips conversion when both the SHA-256 hash and engine versions match. Each worker replaces a temporary file in the output directory after writing it. The sample assumes one writer per file and no concurrent edits. It doesn't propagate ACLs, reconcile deletes, handle arbitrary filenames, or use Change Feed.

## Requirements

- Bash, Python 3.12, and `kubectl` configured for a dedicated Linux AKS test cluster. You need permission to create a namespace, a StorageClass, claims, pods, a ConfigMap and a StatefulSet, and to run `kubectl exec`.
- Two schedulable nodes. Each converter requests half a CPU and 1 GiB of memory, with limits of one CPU and 2 GiB. Allow access to Docker Hub and PyPI. For restricted environments, use an approved image with the dependencies preinstalled instead of installing them at startup.
- Azure Files CSI driver 1.35.0 or later, SSD provisioned v2 availability, and a cluster identity with storage provisioning permissions. Check DNS and outbound TCP port 445 to the file endpoint. See [Azure Files with AKS](https://learn.microsoft.com/azure/storage/files/azure-kubernetes-service-workloads).

**Cost and deletion:** [storage.yaml](manifests/storage.yaml) creates two billable 32 GiB SSD LRS shares with 3,000 IOPS and 100 MiB/s each. The `Delete` reclaim policy deletes backing shares when claims are removed. Never substitute production claims. Keep track of which resources you create, including on partial failure.

## Run from this directory

Use one Bash session. Confirm the context. Both resource lookups must succeed and print nothing. If either name exists or a command fails, stop. Don't delete pre-existing resources.

```bash
ctx=$(kubectl config current-context)
echo "$ctx"
ns=docling-lab13
kubectl --context "$ctx" get namespace "$ns" --ignore-not-found
kubectl --context "$ctx" get storageclass docling-lab13-smb --ignore-not-found
```

Create [the workers](manifests/workers.yaml) only after both claims bind. Record the volume handles to verify cleanup later.

```bash
kubectl --context "$ctx" create -f manifests/storage.yaml
kubectl --context "$ctx" -n "$ns" wait --for=jsonpath='{.status.phase}'=Bound pvc/source pvc/derived --timeout=5m
for claim in source derived; do
  pv=$(kubectl --context "$ctx" -n "$ns" get pvc "$claim" -o jsonpath='{.spec.volumeName}')
  kubectl --context "$ctx" get pv "$pv" -o custom-columns=NAME:.metadata.name,HANDLE:.spec.csi.volumeHandle
done
kubectl --context "$ctx" -n "$ns" create configmap docling-recipe --from-file=requirements.txt
kubectl --context "$ctx" create -f manifests/workers.yaml
kubectl --context "$ctx" -n "$ns" rollout status statefulset/converter --timeout=10m
kubectl --context "$ctx" -n "$ns" wait --for=condition=Ready pod/fixtures --timeout=2m
python3 benchmarks/smoke.py --context "$ctx" --output results.json
```

The [runner](benchmarks/smoke.py) passes the script to each pod over standard input. The fixture pod writes inputs and independently verifies outputs. Converters mount the source read-only and output read/write. The runner checks CIFS mount modes and worker placement. It waits two seconds before each pass for the one-second SMB attribute cache. Run once per fresh deployment and use a new report filename.

| Pass | Converted | Reused | Verified |
|---|---:|---:|---:|
| Initial | 24 | 0 | 24 |
| Unchanged | 0 | 24 | 24 |
| Two edits and one addition | 3 | 22 | 25 |

Inspect `results.json` for each worker's filenames. Only `002.html`, `007.md`, and `024.html` should be converted on the final pass. Timings include interpreter startup and remote command execution. They aren't storage benchmarks.

If a worker stays pending, check node availability and `kubectl describe pod` events. For mount errors, check the CSI driver, network and share permissions. For startup failures, inspect converter logs for dependency installation errors. The fixture container sleeps for 3,500 seconds before restarting; use a fresh deployment if the run is interrupted.

## Clean up

After a successful run, remove only this sample's resources. For a partial deployment, run only the commands for resources you created. Wait for pods to release their mounts before removing claims.

```bash
kubectl --context "$ctx" delete -f manifests/workers.yaml --cascade=foreground
kubectl --context "$ctx" -n "$ns" delete pvc source derived
kubectl --context "$ctx" delete storageclass docling-lab13-smb
kubectl --context "$ctx" delete namespace "$ns"
```

Verify both recorded PVs disappear with `kubectl get pv` and confirm both shares are gone in the Azure portal. Investigate any remaining resources before leaving the lab. Don't delete the shared storage account or cluster.

## Optional local check

In a Python 3.12 virtual environment, install the converter and run the same three passes without Kubernetes. This validates document processing only, not SMB mounts or node placement.

```bash
python3 -m pip install -r requirements.txt
python3 benchmarks/smoke.py --output local-results.json
```
