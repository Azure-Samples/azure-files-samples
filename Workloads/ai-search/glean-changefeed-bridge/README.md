# Near-Real-Time Glean AI Search on Azure Files with Change Feed (Minutes Instead of 48-Hour Crawls)

This sample deploys a lightweight, keyless Python bridge on Azure Kubernetes Service (AKS) that reads [Azure Files change feed (preview)](https://learn.microsoft.com/en-us/azure/storage/files/storage-files-change-feed) using Microsoft Entra ID (`allowSharedKeyAccess = false`) and pushes incremental file updates, permission refresh flags, and deletes straight to the Glean Indexing API. It shrinks Glean search freshness from **48 hours down to 1 to 4 minutes**, cuts ACL-aware discovery requests by **2,628x** (`61.5x` faster on 10,000 files), and reduces monthly storage and crawler costs by **60% to 81%** without migrating data off Azure Files.

## Before vs. After: Eliminating 48-hour crawls and stale file permissions

Glean's native Azure Files connector traverses directory trees every 48 hours by default and refreshes file-system permissions only during those file fetches. Reading Change Feed lets your authoritative files stay in Azure Files while Glean stays continuously current.

```mermaid
flowchart TB
    subgraph OLD["Before: 48-Hour Full Directory Crawl"]
        direction LR
        O1["Azure File Share<br/>Docs & NTFS ACLs"] -->|"Walk every folder every 48h<br/>10,510 reqs per 10k ACL check"| O2["Periodic REST Crawl"]
        O2 -->|"Up to 48h stale docs & ACLs<br/>High Hot/Cool List fees"| O3["Glean Enterprise Search"]
    end

    subgraph NEW["After: Event-Driven Change Feed Bridge (1 to 4 Min Freshness)"]
        direction LR
        N1["Azure File Share<br/>Docs & NTFS ACLs"] -->|"~60-130s async Avro log"| N2["$fileschangefeed-&lt;GUID&gt;<br/>System Blob Container"]
        N2 -->|"4 HTTP reqs<br/>Only changed FileIds"| N3["Keyless Python Bridge<br/>3-Role Entra ID"]
        N3 -->|"POST /indexdocuments<br/>& /deletedocument"| N4["Fresh Glean AI Search<br/>& Up-to-Date ACLs"]
    end

    style OLD fill:#fff5f5,stroke:#cf222e,color:#1f2328
    style NEW fill:#f0fff4,stroke:#1a7f37,color:#1f2328
```

## How keyless dual-token authentication works (Two Locked Rooms)

This bridge keeps Azure authentication and Glean authentication completely separate so zero Azure storage keys ever exist:

1. **Azure side (Entra ID Managed Identity or App Registration, `allowSharedKeyAccess = false`):** Assign **three read-only RBAC roles** on the storage account because Azure protects the File Share and Change Feed Blob container behind two separate security locks:
   - **`Reader`** for `Get Share Properties` discovery (`$fileschangefeed-<GUID>`).
   - **`Storage File Data Privileged Reader`** for downloading changed files (requires `x-ms-file-request-intent: backup`).
   - **`Storage Blob Data Reader`** for reading Avro logs in `$fileschangefeed-<GUID>` (omitting this role returns `HTTP 403`).
2. **Glean side (Indexing API Bearer Token):** Use a dedicated **Indexing API** token created in the Glean Admin console. Do not use a Glean Client Search token (Client tokens cannot call `/api/index/v1/*`).

```mermaid
sequenceDiagram
    autonumber
    participant Bridge as AKS Bridge Pod<br/>(Workload Identity)
    participant Entra as Microsoft Entra ID
    participant File as Room 1: File Share<br/>(*.file.core.windows.net)
    participant Blob as Room 2: Change Feed<br/>(*.blob.core.windows.net)
    participant Glean as Glean Indexing API<br/>(/api/index/v1/*)

    Bridge->>Entra: Request short-lived Azure OAuth token (no Shared Key)
    Entra-->>Bridge: Return 1-hour Azure Bearer token
    Bridge->>File: GET /share?restype=share (Role: Reader)
    File-->>Bridge: Header returns $fileschangefeed-GUID container name
    Bridge->>Blob: Read meta/reset-latest.json + new Avro chunks (Role: Blob Data Reader)
    Blob-->>Bridge: Return create, edit, rename, SetSecurityInfo, delete events
    Note over Bridge: Resolve FileId to Path in SQLite and flag ACL updates
    Bridge->>File: GET only changed files (Role: File Priv Reader + backup header)
    File-->>Bridge: Return updated file bytes
    Bridge->>Glean: POST /indexdocuments & /deletedocument (Glean Indexing Token)
    Glean-->>Bridge: HTTP 200 OK (incremental updates accepted)
    Note over Bridge: Commit SQLite chunk cursor only after Glean returns 200
```

## How the tuned v2 pipeline handles real-world edge cases (80.9x speedup)

Live testing revealed four critical Change Feed edge cases plus four tuning refinements that cut burst-sync time from **50.89 s down to 0.63 s** (`795 docs/sec`) and cut storage GET requests by **44.4%**:

```mermaid
flowchart LR
    A["New Avro Chunks<br/>(Chunk Cursor)"] --> B["Coalesce by FileId<br/>3x burst writes -> 1 GET<br/>(-44.4% requests)"]
    B --> C["SQLite WAL Catalog<br/>FileId <-> FullFilePath"]
    C --> D1["Empty write paths<br/>RestWrite / SmbExtend<br/>resolved by FileId"]
    C --> D2["Parent folder rename<br/>& dir RestSetInfo ACL<br/>cascaded to children"]
    C --> D3["Overwrite-rename<br/>emits /deletedocument<br/>for replaced FileId"]
    D1 --> E["16-Worker Pooled<br/>Concurrent Fetch"]
    D2 --> E
    D3 --> E
    E --> F["Glean Indexing API v1<br/>(100-doc batches)"]

    style B fill:#ddf4ff,stroke:#0969da,color:#1f2328
    style C fill:#fff8c5,stroke:#bf8700,color:#1f2328
    style F fill:#dafbe1,stroke:#1a7f37,color:#1f2328
```

## Measured in-region benchmark and monthly cost impact (`eastus2euap`, 1.5 ms RTT)

### Discovery performance (10,000 nested files, 510 folders, 1% churn)

| Method | Discovery Time | Requests | Notes |
| --- | --- | --- | --- |
| Full File REST walk (1T, timestamps only) | `9.15 s` | `510` | Scales linearly `O(N)` |
| Full File REST walk (8T + per-file ACL `HEAD`) | `20.00 s` | `10,510` | `~139 hrs` projected at 250M files |
| **Change Feed bridge (`Standard_LRS`, keyless Entra)** | **`0.33 s`** | **`4`** | **61.5x faster and 2,628x fewer ops vs. ACL walk** |
| **Tuned v2 burst sync (`5%` churn, 1,800 raw events)** | **`0.63 s` total** | **`502`** | **80.9x faster than naive serial reader (`795 docs/sec`)** |

### Estimated monthly cost savings (`eastus2` retail rates)

Eliminating 48-hour full walks removes Hot and Cool List transaction spikes (`$0.0813 / 10K`), letting estates move off Transaction Optimized shares while Change Feed Avro logs cost just `$0.02` to `$0.15/month`:

| Tier | Workload Profile | Existing Full Crawl / mo | With Change Feed (Hot ZRS / HDD Prov v2) | Monthly Savings |
| --- | --- | --- | --- | --- |
| **Starter** | `500 GiB`, `100k` files, LRS | `$61` | `$18` (cron) / `$43` (B2s) | **`-29%` to `-71%`** |
| **Mid-Scale** | `10 TiB`, `10M` files, ZRS + PEs | `$983` | `$370` (Hot ZRS) / `$308` (HDD Prov v2) | **`-62%` to `-69%`** |
| **Large-Scale** | `100 TiB`, `100M` files, ZRS + PEs | `$8,585` | `$3,404` (Hot) / `$1,668` (HDD Prov v2) | **`-60%` to `-81%`** |

## Folder layout

```text
Workloads/ai-search/glean-changefeed-bridge/
├── README.md
├── Dockerfile
├── requirements.txt
├── install/
│   ├── deploy.sh                # Parameterized 3-role Entra RBAC + AKS CronJob setup
│   └── glean-cf-cronjob.yaml    # Kubernetes CronJob + PVC for SQLite catalog
└── scripts/
    ├── glean_cf_sync.py         # Keyless Change Feed -> Glean Indexing API v1 bridge
    └── verify-bridge.sh         # Safe DRY_RUN=true Azure auth & payload check
```

## Quickstart

1. Create a Glean custom datasource (for example `azurefiles_cf`) and store your Glean Indexing API token as a Kubernetes secret:

```bash
kubectl create namespace glean-changefeed --dry-run=client -o yaml | kubectl apply -f -
kubectl -n glean-changefeed create secret generic glean-indexing-auth \
  --from-literal=api-token="<your-glean-indexing-api-token>"
```

2. Deploy the three Entra RBAC assignments and scheduled AKS bridge:

```bash
export RESOURCE_GROUP="rg-azurefiles-changefeed"
export STORAGE_ACCOUNT="stcfstdlrs01"
export FILE_SHARE="cf-search-test"
export GLEAN_SERVER_URL="https://mycompany-be.glean.com"
export GLEAN_DATASOURCE="azurefiles_cf"
export MANAGED_IDENTITY_CLIENT_ID="<workload-identity-client-id>"
export MANAGED_IDENTITY_PRINCIPAL_ID="<workload-identity-object-id>"
export BRIDGE_IMAGE="<your-acr>.azurecr.io/glean-cf-bridge:v1"

./install/deploy.sh
```

3. Run a safe local dry-run before pointing at production Glean:

```bash
DRY_RUN=true ./scripts/verify-bridge.sh
```

## Private network checklist

When public network access is disabled on the storage account, configure **two** Private Endpoints in your VNet: one for `file` (`*.file.core.windows.net`) and one for `blob` (`*.blob.core.windows.net`) so the bridge can read both the share and `$fileschangefeed-<GUID>`.
