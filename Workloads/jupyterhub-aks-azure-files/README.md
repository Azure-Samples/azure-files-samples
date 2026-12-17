# Multiuser JupyterHub on AKS with Azure Files SSD (NFS 4.1)

This tutorial shows how to run **Zero to JupyterHub on Kubernetes (z2jh)** on **Azure Kubernetes Service (AKS)** backed by a single **Azure Files SSD Provisioned v2 (NFS 4.1)** `ReadWriteMany` (RWX) volume.

By default, Kubernetes notebook platforms provision one block disk (Azure Managed Disk, `ReadWriteOnce`) per user. As a university class, data science team, or AI lab grows from 10 users to hundreds of users, one-disk-per-user storage creates three painful bottlenecks:

1. **Per-VM data disk limits stall user packing:** Every Azure VM size enforces a strict `MaxDataDiskCount` (for example, 8 data disks on `Standard_D4as_v6` or 16 on `Standard_E8as_v6`). User pods get stuck `Pending` even when the node still has plenty of free CPU and memory.
2. **Slow cross-node logins:** When a returning user lands on a different AKS node, Azure must detach their Managed Disk from the old VM and attach it to the new VM before JupyterLab can start.
3. **Wasted storage spend and duplicated datasets:** Provisioning one 32 GiB or 64 GiB Managed Disk per user leaves most provisioned space empty 24x7, and shared datasets often have to be copied into every user's disk.

Using **one shared Azure Files SSD Provisioned v2 (NFS 4.1) PVC** solves all three issues: every user gets an isolated home folder via `subPath: "home/{username}"`, everyone shares `/home/shared` without copying datasets, and ephemeral runtime/SQLite files stay on fast pod-local `/tmp`. Because AKS dynamically provisions the NFS 4.1 share over a private VNet endpoint, **no storage account keys or Kubernetes Secrets are required**.

---

## What Is Zero to JupyterHub on Kubernetes?

**JupyterHub** is an open-source platform that lets teams, classrooms, and AI labs give each person their own private JupyterLab notebook environment from one shared web URL.

**Zero to JupyterHub on Kubernetes (z2jh)** is the official Helm chart and Kubernetes integration that runs JupyterHub natively on a Kubernetes cluster such as AKS. Instead of keeping permanent VMs running for every user, `z2jh` uses **KubeSpawner** to spin up a dedicated Kubernetes pod on demand when a user signs in, attaches their persistent home directory, and stops the pod when they go idle so compute resources return to the cluster.

```mermaid
sequenceDiagram
    actor User as User (Browser)
    participant Proxy as JupyterHub Proxy
    participant Hub as Hub + KubeSpawner
    participant Pod as Single-User Pod (AKS Node)
    participant AF as Azure Files SSD v2 (NFS 4.1)

    User->>Proxy: 1. Sign in at JupyterHub URL
    Proxy->>Hub: 2. Authenticate user (for example, alice)
    Hub->>Pod: 3. Schedule dedicated JupyterLab pod on any AKS node
    Pod->>AF: 4. Mount subPath home/alice at /home/jovyan + shared at /home/shared
    User->>Pod: 5. Run notebooks & save work (runtime/SQLite stays on local /tmp)
    Note over Pod,AF: Pod stops when idle, and next login mounts home/alice on any node in about 4 s
```

- **Proxy:** Single entry point that routes browser traffic to either the Hub login page or each user's running notebook pod.
- **Hub + KubeSpawner:** Handles login, tracks active sessions, and asks Kubernetes to create or stop individual single-user pods.
- **Single-user pods:** Ephemeral containers running JupyterLab (one pod per active user). Because pods are ephemeral and can move to different AKS nodes between logins, persistent storage (Azure Files) is what preserves every user's notebooks and datasets.

---

## Choosing Between NFS 4.1 (This Guide) and SMB with Workload ID

Microsoft also publishes an AKS Terraform guide using Azure Files SMB: [Deploy JupyterHub on Azure Kubernetes Service with Terraform](https://learn.microsoft.com/en-us/azure/aks/deploy-jupyterhub-aks-terraform). Both approaches eliminate per-VM Azure Managed Disk caps, and each fits a different set of priorities:

| Priority | This Guide: Azure Files SSD v2 (NFS 4.1, 1 Pooled PVC) | [AKS Terraform Guide](https://learn.microsoft.com/en-us/azure/aks/deploy-jupyterhub-aks-terraform): Azure Files SMB + Workload ID |
| --- | --- | --- |
| **Linux POSIX permissions** | **Native POSIX permissions** out of the box (no `JUPYTER_ALLOW_INSECURE_WRITES=1` workaround needed). | SMB lacks full Linux POSIX permissions and sets `JUPYTER_ALLOW_INSECURE_WRITES=1`. |
| **AKS CSI setup** | Uses the **built-in AKS Azure Files CSI driver** with zero custom driver installation. | Disables the managed CSI driver to install CSI `v1.35.2` for Workload ID token auth (`sec=krb5`). |
| **Share topology & quota** | **1 shared SSD v2 volume** (`subPath: "home/{username}"` + `/home/shared`) with independent IOPS/bandwidth scaling. | **1 dynamic SMB share per user** (`10 GiB` default per user) plus a separate shared file share. |
| **Best fit** | Teams wanting native Linux POSIX behavior, SSD low latency, 1-share operational simplicity, and lower pooled storage cost. | Teams requiring per-user SMB share quotas, zone-redundant Standard SMB (`Standard_ZRS`), Entra Kerberos auth, and a Terraform + GitHub OAuth starter. |

---

## Architecture: One Shared Volume, Per-User Isolation, Local Runtime Scratch

```mermaid
flowchart TB
    subgraph Users["Data Scientists, Students, and AI Engineers"]
        Hub["JupyterHub Hub & Proxy (AKS)"]
    end

    subgraph AKS["AKS Node Pool (Scales Past Per-VM Disk Caps)"]
        direction LR
        subgraph NodeA["AKS Node A (Standard_D4as_v6 / E8as_v6)"]
            Pod1["User Pod: alice<br/>/home/jovyan -> subPath: home/alice<br/>/home/shared -> subPath: shared"]
            Pod2["User Pod: bob<br/>/home/jovyan -> subPath: home/bob<br/>/home/shared -> subPath: shared"]
            TmpA[("Pod-Local /tmp (emptyDir)<br/>JUPYTER_RUNTIME_DIR<br/>IPYTHONDIR (history.sqlite)<br/>PIP_CACHE_DIR")]
            Pod1 <--> TmpA
            Pod2 <--> TmpA
        end
        subgraph NodeB["AKS Node B (Instant Cross-Node Resume)"]
            PodN["User Pod: user-N<br/>/home/jovyan -> subPath: home/user-N<br/>/home/shared -> subPath: shared"]
            TmpB[("Pod-Local /tmp (emptyDir)<br/>JUPYTER_RUNTIME_DIR<br/>IPYTHONDIR (history.sqlite)<br/>PIP_CACHE_DIR")]
            PodN <--> TmpB
        end
    end

    subgraph Share["Azure Files SSD Provisioned v2 (NFS 4.1, 1x Shared RWX PVC)"]
        AF[("jupyterhub-azurefiles-shared<br/>PremiumV2_LRS · 100+ GiB · 10,000 IOPS · 250+ MiB/s<br/>/home/alice/ · /home/bob/ · /home/user-N/ (isolated via subPath)<br/>/shared/ (team datasets & notebooks, mounted at /home/shared)")]
    end

    Hub --> Pod1
    Hub --> Pod2
    Hub --> PodN

    Pod1 <-->|"RWX subPath (0 disks attached)"| AF
    Pod2 <-->|"RWX subPath (0 disks attached)"| AF
    PodN <-->|"RWX subPath (instant hop)"| AF

    style AF fill:#dafbe1,stroke:#1a7f37,stroke-width:2px,color:#116329
    style TmpA fill:#fff8c5,stroke:#bf8700,stroke-width:1.5px,color:#7c5200
    style TmpB fill:#fff8c5,stroke:#bf8700,stroke-width:1.5px,color:#7c5200
```

### Guide to the Storage Layout Used Here

- **Isolated user homes (`subPath: "home/{username}"`):** Each user pod only mounts its own subdirectory inside the single Azure Files PVC at `/home/jovyan`. User `bob` cannot browse or modify `alice`'s home directory, and Zero to JupyterHub (`uid: 1000`, `fsGid: 100`) initializes permissions automatically with zero custom `initContainers`.
- **Shared team folder (`/home/shared` via `subPath: shared`):** Datasets, course materials, and shared starter notebooks live once in `/shared` and are visible immediately across all nodes via Linux NFS page caching.
- **Pod-local `/tmp` (`emptyDir`):** Keeps Jupyter runtime cookies (`JUPYTER_RUNTIME_DIR`), IPython SQLite command history (`IPYTHONDIR`), and pip download caches (`PIP_CACHE_DIR`) off shared NFS so pods avoid unnecessary metadata chatter and SQLite-on-NFS lock risks.
- **No storage keys required:** Unlike SMB mounts that require creating a Kubernetes Secret with a storage account key, AKS CSI (`file.csi.azure.com`) dynamically configures a private VNet `Microsoft.Storage` service endpoint for NFS 4.1 automatically.

---

## Repository Contents

| Path | Description |
| --- | --- |
| [`install/01-azurefiles-storage.yaml`](./install/01-azurefiles-storage.yaml) | Azure Files SSD Provisioned v2 (`PremiumV2_LRS`, NFS 4.1) `StorageClass` and single `ReadWriteMany` PVC (`100Gi`, `10,000` IOPS, `250 MiB/s`). |
| [`install/02-z2jh-values-azurefiles.yaml`](./install/02-z2jh-values-azurefiles.yaml) | Zero to JupyterHub Helm values wiring `subPath: "home/{username}"`, `/home/shared`, and pod-local `/tmp` environment variables. |
| [`scripts/verify-jupyterhub-storage.sh`](./scripts/verify-jupyterhub-storage.sh) | Automated verification script checking PVC binding, `/tmp` env vars, cross-pod `/home/shared` visibility, and `/home/jovyan` `subPath` isolation. |

---

## Prerequisites

We use three CLI tools (all three are pre-installed if you run from Azure Cloud Shell):

- [Azure CLI (`az`)](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli)
- [kubectl](https://kubernetes.io/docs/tasks/tools/)
- [Helm 3](https://helm.sh/docs/intro/install/)

---

## Step 1. Define Parameters

Set these environment variables for your deployment (keep `JHUB_NAMESPACE="jhub"` unless you also update the namespace in `./install/01-azurefiles-storage.yaml`):

```bash
AKS_RG="rg-jupyterhub-azurefiles"
AKS_CLUSTER_NAME="aks-jupyterhub"
LOCATION="westus2"
NODE_VM_SIZE="Standard_D4as_v6"
JHUB_NAMESPACE="jhub"
JHUB_CHART_VERSION="4.5.0"
```

## Step 2. Create an AKS Cluster (Skip If Using an Existing Cluster)

Create a 2-node AKS cluster with Azure Linux and Azure CNI Overlay (the Azure Files CSI driver `file.csi.azure.com` is enabled by default):

```bash
az group create --name "${AKS_RG}" --location "${LOCATION}"

az aks create \
  --resource-group "${AKS_RG}" \
  --name "${AKS_CLUSTER_NAME}" \
  --os-sku AzureLinux \
  --node-count 2 \
  --node-vm-size "${NODE_VM_SIZE}" \
  --enable-cluster-autoscaler \
  --min-count 2 \
  --max-count 6 \
  --network-plugin azure \
  --network-plugin-mode overlay \
  --generate-ssh-keys

az aks get-credentials --resource-group "${AKS_RG}" --name "${AKS_CLUSTER_NAME}"
kubectl get nodes
```

## Step 3. Create the Azure Files SSD (NFS 4.1) StorageClass and Shared PVC

Create the namespace and apply [`./install/01-azurefiles-storage.yaml`](./install/01-azurefiles-storage.yaml). AKS dynamically creates the `FileStorage` (`PremiumV2_LRS`) storage account, provisions the `100Gi` NFS 4.1 share, and configures VNet access for your cluster subnet:

```bash
kubectl create namespace "${JHUB_NAMESPACE}"
kubectl apply -f ./install/01-azurefiles-storage.yaml
kubectl wait --for=jsonpath='{.status.phase}'=Bound pvc/jupyterhub-azurefiles-shared -n "${JHUB_NAMESPACE}" --timeout=120s
```

## Step 4. Deploy Zero to JupyterHub

Install Zero to JupyterHub using [`./install/02-z2jh-values-azurefiles.yaml`](./install/02-z2jh-values-azurefiles.yaml) (remove `--version "${JHUB_CHART_VERSION}"` if you want the latest chart release):

```bash
helm repo add jupyterhub https://hub.jupyter.org/helm-chart/
helm repo update

helm upgrade --install jhub jupyterhub/jupyterhub \
  --namespace "${JHUB_NAMESPACE}" \
  --version "${JHUB_CHART_VERSION}" \
  --values ./install/02-z2jh-values-azurefiles.yaml
```

> **Upgrading configuration later:** Edit `./install/02-z2jh-values-azurefiles.yaml` and re-run the same `helm upgrade --install` command. For production deployments, replace `authenticator_class: dummy` with Microsoft Entra ID (OAuth) and enable HTTPS Ingress instead of `ClusterIP`.

## Step 5. Verify Multiuser Isolation, `/home/shared`, and Local `/tmp`

Port-forward the JupyterHub proxy service and sign in as two users (for example `alice` and `bob`) at `http://127.0.0.1:8080`:

```bash
kubectl port-forward -n "${JHUB_NAMESPACE}" svc/proxy-public 8080:80
```

In a second terminal, run the included verification script to validate mounts, `/tmp` environment variables, cross-pod `/home/shared` reads, and strict `/home/jovyan` `subPath` isolation automatically:

```bash
chmod +x ./scripts/verify-jupyterhub-storage.sh
./scripts/verify-jupyterhub-storage.sh
```

---

## Live AKS Validation Results (`AKS v1.35.10`, `westus2`)

Validated on `Standard_D4as_v6` nodes running Zero to JupyterHub `4.5.0` (JupyterHub `5.5.5`) with a `100 GiB` `PremiumV2_LRS` NFS 4.1 PVC vs. `managed-csi-premium` `P4` RWO disks:

| Validation Test | Azure Files SSD v2 (NFS 4.1, 1x RWX PVC) | Azure Managed Disk `P4` (RWO, 1 Disk/User) | Takeaway |
| --- | --- | --- | --- |
| **1-VM User Density (`Standard_D4as_v6`, 8-disk cap)** | **12 of 12 real JupyterLab users Running** in `34.63 s` (0 data disks attached, 30% CPU / 54% RAM) | **Blocked at User #9** (`FailedScheduling: exceed max volume count`) at only **5% CPU / 42% RAM** | Eliminates the per-VM data disk wall so you pack more users per VM without buying extra compute nodes. |
| **Cross-Node User Resume (3 alternating hops, Node A <-> Node B)** | **3.94 s avg** login-to-ready (`5.92 s` total) | **23.54 s avg** login-to-ready (`25.46 s` total) | **6.0x faster cross-node resume** (`-19.6 s` per login) with zero disk detach/attach waits. |
| **Shared `/home/shared` 128 MiB Dataset I/O (4 pods, 2 nodes)** | Write `274.3 MiB/s`; cold cross-node read `282.8 MiB/s`; 4-pod warm re-read **`997 to 1,111 MiB/s`** | Requires duplicating datasets onto every user disk | Single shared copy with GB/s warm Linux NFS page-cache reads across pods. |
| **Permissions & SQLite Guardrail** | `alice` and `bob` started with **0 `initContainers`**; strict `subPath` isolation; `history.sqlite` on `/tmp` | Separate disk per user | Zero extra init scripts; note `nbformat` still stores single-user `nbsignatures.db` inside each user's isolated home. |

---

## Real-World Storage & Compute TCO Advantage (`westus2` PAYG Rates)

Modeled using live Azure Retail Prices (`westus2`, Linux PAYG, 730 hrs/mo: Azure Files SSD Provisioned v2 at `$0.10001/GiB/mo`, `$0.02701/IOPS/mo` above 3,000 free IOPS, `$0.03942/MiBps/mo` above 100 MiB/s free vs. `P4` `$4.80`, `P6` `$9.28`, `E8as_v6` `$348.21`, `E16as_v6` `$696.42`):

| Real-World Deployment | Managed Disk (1 Disk/User) Storage | Azure Files SSD v2 (1 Pooled Share) Storage | Storage Savings | Total Monthly TCO Savings (Incl. Avoided Disk-Cap VMs) |
| --- | --- | --- | --- | --- |
| **University Data Science Course** (500 students, 120 peak, `E8as_v6`) | `$2,400/mo` (`500 x P4`) | **`$243/mo`** (`1,500 GiB` pool) | **-89.9%** (`-$2,157/mo`) | **`-$3,202/mo` (`-$38,426/yr`, `-61.7%` TCO)** (3 fewer VMs) |
| **Enterprise AI Team** (250 scientists, 80 peak, `E16as_v6`) | `$2,320/mo` (`250 x P6`) | **`$724/mo`** (`4,000 GiB` pool) | **-68.8%** (`-$1,596/mo`) | **`-$1,596/mo` (`-$19,157/yr`, `-36.2%` TCO)** (pure storage win) |
| **Enterprise AI Lab / Hackathon** (1,500 users, 300 peak, `E8as_v6`) | `$13,920/mo` (`1,500 x P6`) | **`$2,083/mo`** (`12,000 GiB` pool) | **-85.0%** (`-$11,837/mo`) | **`-$13,926/mo` (`-$167,115/yr`, `-67.8%` TCO)** (6 fewer VMs) |

> **Break-even note:** Pooling on Azure Files SSD v2 typically wins whenever average per-user disk fill stays below ~55% to 65% (or whenever per-VM disk caps force extra VMs). For a very small team with consistently high per-disk utilization (for example, 15 power users filling 78% of `E10` Standard SSD disks) and no shared datasets, individual Standard SSD disks can be slightly cheaper.

---

## Production Tips and Common Pitfalls

These five guardrails address the most frequent issues reported by Kubernetes JupyterHub operators:

1. **Keep `hub.db` off shared NFS:** JupyterHub's own hub pod uses SQLite (`hub.db`) by default. Keep `hub.db` on AKS's default Managed Disk StorageClass (`managed-csi`) or use an external Azure Database for PostgreSQL (`hub.db.type: postgres`). Don't set an Azure Files `StorageClass` as the cluster default for `hub.db`, because SQLite locking on network storage can prevent the hub pod from starting.
2. **Monitor shared-PVC capacity and plan for quotas:** All users mounting `subPath: "home/{username}"` share the single PVC's total capacity (NFS `subPath` doesn't enforce per-directory hard quotas). Configure Azure Monitor capacity alerts, rely on `allowVolumeExpansion: true` for online share growth, and consider the [AKS Terraform SMB per-user PVC guide](https://learn.microsoft.com/en-us/azure/aks/deploy-jupyterhub-aks-terraform) if hard per-user byte quotas are mandatory.
3. **Mount `/home/shared` read-only for students or analysts:** To prevent users from accidentally deleting shared course materials or datasets, add `readOnly: true` to the `1-jupyterhub-shared` entry under `singleuser.storage.extraVolumeMounts` (or use `singleuser.profileList` so instructors get `readOnly: false` while students get `readOnly: true`).
4. **Don't mix SMB mount options onto an NFS `StorageClass`:** Options such as `dir_mode`, `file_mode`, `mfsymlinks`, and `nobrl` apply only to SMB (`cifs`) shares and break NFS 4.1 mounts. Use only NFS mount options (`nconnect=4`, `noatime`, `actimeo=30`) and leave `rootSquash` at its default (`NoRootSquash`) so `uid: 1000` and `fsGid: 100` initialize user directories cleanly with zero `initContainers`.
5. **Bake Python and Conda environments into your container image:** Installing large `conda` or `pip` environments directly into `/home/jovyan` creates tens of thousands of tiny metadata calls over NFS. Keep `PIP_CACHE_DIR` on `/tmp` (already set in `install/02-z2jh-values-azurefiles.yaml`) and pre-install common data science packages in your singleuser Docker image.

---

## Removing Resources

To clean up all Kubernetes resources created in this tutorial:

```bash
helm uninstall jhub -n "${JHUB_NAMESPACE}" --wait
kubectl delete pvc jupyterhub-azurefiles-shared -n "${JHUB_NAMESPACE}" --wait
kubectl delete namespace "${JHUB_NAMESPACE}" --wait
kubectl delete storageclass azurefiles-jupyterhub-nfs-v2 --wait
```

If you created a dedicated test resource group in Step 2, delete the resource group to stop all remaining Azure charges:

```bash
az group delete --name "${AKS_RG}" --yes --no-wait
```