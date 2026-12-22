# Resume Axolotl fine-tuning on another AKS node with Azure Files

This sample uses Azure Files SSD (NFS 4.1) to keep training checkpoints available when a Kubernetes Job ends. Axolotl writes to pod-local storage and copies completed checkpoints to the share in the background. A second Job starts with an empty local directory on another GPU node and resumes from the share.

The first Job trains a Qwen2.5-7B LoRA adapter for 10 steps. The second extends the same run to 20 steps total, using a constant learning rate. This controlled handoff tests recovery, not Spot eviction or automatic failover. No node is stopped or reformatted.

## Prerequisites

- A dedicated Linux AKS test environment, Bash, and `kubectl` configured for the cluster. You need permission to create a namespace, StorageClass, claim, ConfigMap, and Jobs.
- Two different GPU nodes with the `nvidia.com/gpu` resource available. Use Linux AMD64 nodes with a CUDA 13-compatible driver, such as two A100 80 GB nodes. Each Job requests one GPU, eight CPUs, 48 GiB of RAM and 40 GiB of ephemeral storage. Allow additional space for the image. The Jobs run sequentially.
- Azure Files CSI driver 1.35.0 or later and a region that supports SSD provisioned v2. Allow NFS traffic over TCP 2049 from both nodes. Check subnet access, DNS and private endpoints if your network is restricted. See [Use Azure Files with AKS](https://learn.microsoft.com/azure/storage/files/azure-kubernetes-service-workloads).
- Access to Docker Hub and Hugging Face from both nodes. Review the [model license](https://huggingface.co/Qwen/Qwen2.5-7B) before use. Each Job downloads the same pinned model revision. The [preparation script](prepare.py) generates synthetic arithmetic examples, not a quality benchmark.

**Cost and data safety:** GPU nodes and the provisioned share incur charges even between Jobs. This example provisions 100 GiB, 6,000 IOPS and 500 MiB/s. Use only disposable data and a trusted, isolated environment. Training state can contain executable serialized objects. Never restore checkpoints from untrusted writers. The `Delete` reclaim policy removes the backing share when the claim is deleted.

## Create the shared storage

Run from this directory. Use a new namespace and StorageClass. If either name already exists, stop rather than reuse it.

```bash
kubectl config current-context
kubectl get namespace axolotl-demo --ignore-not-found
kubectl get storageclass axolotl-demo-nfs --ignore-not-found
kubectl get nodes -L kubernetes.io/hostname -o wide
```

Choose the `kubernetes.io/hostname` label values of two schedulable GPU nodes. Check the available resources and taints with `kubectl describe node`. The sample tolerates GPU and AKS Spot taints.

```bash
NODE_A='replace-with-first-hostname'
NODE_B='replace-with-second-hostname'
kubectl create namespace axolotl-demo
kubectl -n axolotl-demo create -f storage.yaml
kubectl -n axolotl-demo wait --for=jsonpath='{.status.phase}'=Bound pvc/checkpoints --timeout=5m
kubectl -n axolotl-demo create configmap recipe \
  --from-file=train.yaml --from-file=train.sh --from-file=prepare.py
```

[storage.yaml](storage.yaml) creates one ReadWriteMany claim. [run-stage.sh](run-stage.sh) mounts it at `/share` in both Jobs. Each pod gets its own `emptyDir` at `/local`. This volume isn't necessarily NVMe. The pinned image contains Axolotl 0.22.0.

## Save and resume

Run each block only after the previous one succeeds. Don't run concurrent writers against the same mirror directory.

```bash
bash run-stage.sh first "$NODE_A"
kubectl -n axolotl-demo wait --for=condition=complete job/first --timeout=31m
kubectl -n axolotl-demo logs job/first
```

Look for `Verified shared checkpoint: 10` and successful file comparisons. [train.yaml](train.yaml) saves optimizer, scheduler and random number state along with the adapter. [train.sh](train.sh) checks the trainer step and compares the local files with their shared copies.

```bash
bash run-stage.sh resume "$NODE_B"
kubectl -n axolotl-demo wait --for=condition=complete job/resume --timeout=31m
kubectl -n axolotl-demo logs job/resume
kubectl -n axolotl-demo get pods -o wide
```

Verify that the pods ran on different nodes. Look for the auto-resume message pointing to `/share/demo/checkpoint-10`, then `Verified shared checkpoint: 20`. Reaching step 20 alone isn't proof of recovery. The second Job fails if it doesn't see the expected resume message.

## Troubleshoot

- **Pending claim or pod:** Inspect `kubectl -n axolotl-demo get events --sort-by=.lastTimestamp`. Check CSI permissions, NFS connectivity, node labels, GPU capacity and taints.
- **Job failure:** Inspect the pod logs and `kubectl -n axolotl-demo describe jobs`. Each Job has a 30-minute deadline and no retries. A failed Job can leave partial output. Clean up and use fresh storage for a new test.
- **Missing shared checkpoint:** Check the mirror log before relying on local saves. Axolotl can skip a copy when its queue fills. Use one directory per run and set a retention limit for long jobs. See [Axolotl checkpoint mirroring](https://github.com/axolotl-ai-cloud/axolotl/blob/v0.22.0/docs/checkpoint_saving.qmd).

## Clean up

Confirm the namespace contains only this test. Export any results you need first. These commands delete the Jobs, namespace, claim and backing share, including all checkpoints.

```bash
PV=$(kubectl -n axolotl-demo get pvc checkpoints -o jsonpath='{.spec.volumeName}')
kubectl -n axolotl-demo delete jobs first resume --ignore-not-found
kubectl delete namespace axolotl-demo
if [[ -n "$PV" ]]; then kubectl wait --for=delete "pv/$PV" --timeout=5m; fi
kubectl delete storageclass axolotl-demo-nfs
```

Verify share removal in Azure. Remove any dedicated GPU resources you created separately. Deleting the namespace doesn't stop GPU billing.
