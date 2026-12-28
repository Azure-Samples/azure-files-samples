# Process shared images with Daft on AKS

Use two Linux nodes in Azure Kubernetes Service (AKS) to resize a synthetic image collection on Azure Files. Check that the two partitions reproduce a single-worker result, including the row for an unreadable JPEG. This tests file access and output correctness, not throughput, concurrent scheduling, Ray or GPU inference.

```text
Seed Job: create a new run directory on the NFS share
  images/ (12 JPEGs, broken.jpg and manifest.json)
    |-- node A: read /images, write /output -> part-0/ (7 rows)
    |-- node B: read /images, write /output -> part-1/ (6 rows)
  reference/ (all 13 rows)
Verify Job: read both partitions and reference/ without writing
```

## Try the conversion locally

Use Python 3.12 in a new virtual environment from this directory:

```powershell
python -m pip install -r requirements.txt
python smoke.py
python -m unittest test_jobs
```

Expect 12 verified RGB thumbnails and one flagged input. A warning about `broken.jpg` is expected. The local test uses real Parquet files and simulated worker receipts in a temporary directory. It doesn't test Kubernetes mounts.

## Run on AKS

Use PowerShell 7.4 or later, Azure CLI, and `kubectl`. You need two distinct, schedulable Linux AMD64 nodes, permission to read the claim and create, inspect, log and delete Jobs and their pods, and a registry that AKS can pull from. Use an existing, dedicated, bound `ReadWriteMany` [Azure Files NFS claim](https://learn.microsoft.com/azure/aks/azure-files-csi) in a test namespace. Both nodes must reach the share and UID/GID 1000 must be able to create a directory there. Use a trusted share: the seed Job mounts the root writable. Read-only worker mounts are not a tenant isolation boundary.

Inspect the target cluster and replace the example settings. Choose the values of the **hostname labels**, which can differ from node names. Use a new run ID for each attempt. Azure compute, storage, registry and build charges can apply.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$ctx = 'your-aks-context'
$ns = 'your-test-namespace'
$claim = 'your-nfs-claim'
$registry = 'yourregistry'
kubectl --context $ctx get nodes -L kubernetes.io/hostname,kubernetes.io/os,kubernetes.io/arch
kubectl --context $ctx -n $ns get pvc $claim
$nodes = 'hostname-a','hostname-b'
$run = 'daft-' + (Get-Date -Format yyyyMMddHHmmss)
$server = az acr show -n $registry --query loginServer -o tsv
$digest = az acr build -r $registry -t "daft-images:$run" --no-logs . --query 'outputImages[0].digest' -o tsv
.\run.ps1 -Context $ctx -Namespace $ns -Claim $claim -Hostnames $nodes -Run $run -Image "$server/daft-images@$digest"
```

The launcher waits for the seed Job, starts both workers, then runs verification. Each worker checks all 13 file hashes and expects a write probe on `/images` to fail with `EROFS`. It reads a different subset with native Daft and writes Parquet only in its own output directory. The verifier checks different node names, exact IDs, RGB pixels, 224 x 224 dimensions, encoded PNG bytes and the null rejection. Look for `"matched_rows": 13` and `"rejected": ["broken.jpg"]` in the last JSON record.

If a Job times out, inspect `kubectl --context $ctx -n $ns describe pods -l "job-name=$run-seed"` (substitute the failing Job). Check node labels, taints, image access, NFS connectivity and directory permissions. Do not make the input mount writable to resolve a failed check.

## Clean up

```powershell
kubectl --context $ctx -n $ns delete job "$run-seed" "$run-worker-0" "$run-worker-1" "$run-verify" --ignore-not-found
```

This leaves the claim and files intact. After reviewing the results, remove only the directory named by `$run` from the test share and retire the dedicated image according to your registry retention policy. Don't delete a shared claim, share, registry or cluster.
