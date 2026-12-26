# Check a verl checkpoint on Azure Files before restarting training

An interrupted save can leave a newer directory containing only model weights. Check the expected step on a read-only Azure Files NFS mount before allocating replacement GPUs. This sample doesn't load tensors, write to the share, choose a fallback step, or launch training.

## Scope

Use a stopped, trusted, synchronous actor-only run with one full set of model, optimizer and extra-state files per FSDP rank and a stateful data loader. The layout follows [verl's FSDP checkpoint manager](https://github.com/verl-project/verl/blob/4323e8ec7a9c02b8bdf7a0d9e52aa475219272f6/verl/workers/engine/fsdp/utils/checkpoint_manager.py). It isn't a check for adapter-only saves, critic checkpoints, asynchronous backends, or arbitrary PyTorch distributed checkpoints.

Use Python 3.11 or later. No packages, cloud credentials or GPUs are required for the local tests. From this directory run:

```bash
python3 -m unittest -v test_check_layout
```

The tests use temporary placeholder files, not real weights. They include a complete step 10 beside an incomplete step 20.

## Check an existing share on Azure Kubernetes Service

Use a Linux AKS cluster with the Azure Files CSI driver, a bound NFS persistent volume claim (PVC) and network access to the share. You need permission to create a pod and run commands in it. Use a trusted namespace and an approved Python image. Stop all checkpoint writers first.

1. Set the context and namespace explicitly. In [reader.yaml](reader.yaml), replace `checkpoints` with the existing claim name if needed. The pod must be in the same namespace as the claim. Review its UID and GID against the share's UNIX permissions.

   ```bash
   ctx='your-aks-context'
   ns='your-training-namespace'
   kubectl --context "$ctx" -n "$ns" get pvc checkpoints
   kubectl --context "$ctx" -n "$ns" create -f reader.yaml
   kubectl --context "$ctx" -n "$ns" wait --for=condition=Ready pod/verl-check-reader --timeout=180s
   ```

2. Use the run directory relative to the root of the share, not a `global_step_*` directory. Obtain the expected last completed step and FSDP rank count from independent training records. The rank count isn't necessarily the machine count.

   ```bash
   kubectl --context "$ctx" -n "$ns" exec -i verl-check-reader -- \
     python - /checkpoints/run-01 --step 10 --workers 2 < check_layout.py
   ```

   The command sends the local script to Python over standard input. It doesn't copy the training data. A successful check prints:

   ```text
   Layout only: /checkpoints/run-01/global_step_10. Contents and training continuity are not verified.
   ```

   A nonzero exit means stop. Check the mount, permissions, tracker, `actor/fsdp_config.json`, rank files and `data.pt`. Don't rewrite the tracker or pick the highest folder number. If the tracker points to 20 but you requested 10, the check fails even if 10 exists.

3. Delete only the reader you created, including after a failed check:

   ```bash
   kubectl --context "$ctx" -n "$ns" delete pod verl-check-reader
   ```

   The pod expires after 15 minutes. Never delete the namespace or PVC as part of this check. The underlying share can be deleted with its claim depending on reclaim policy. Storage charges continue.

Before resuming, verify file hashes against a trusted independent manifest and confirm the model configuration, dataset and software versions match. Restore to a separate output path and compare optimizer counters, random state, next input IDs and the first resumed update against a known control. A nonempty corrupt file can pass this layout check.
