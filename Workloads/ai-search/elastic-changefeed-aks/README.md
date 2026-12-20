# Speed Up Elasticsearch Indexing on Azure Files by 26x with Change Feed (No Full Folder Walks)

This sample deploys a standalone, keyless Python connector on Azure Kubernetes Service (AKS) that keeps an Elasticsearch index synchronized with an Azure file share by reading [Azure Files change feed (preview)](https://learn.microsoft.com/en-us/azure/storage/files/storage-files-change-feed). Instead of walking every folder on every incremental run, the connector reads only what changed, cutting discovery time by **26x** on 10,000 files, cutting monthly storage and crawler costs by **60% to 81%** at production scale, and eliminating storage account keys (`allowSharedKeyAccess = false`).

## Before vs. After: Why Change Feed transforms enterprise search

Traditional SMB and REST network-share crawlers recursively list every folder on every sync. On large shares with millions of files, full directory walks take hours or days and trigger steep list-operation fees on Hot and Cool Azure Files tiers.

```mermaid
flowchart TB
    subgraph OLD["Before: Full Directory Walk (Scales Linearly with Total Files)"]
        direction LR
        O1["Azure File Share<br/>10M to 250M files"] -->|"Walk every folder<br/>510+ ops per 10k files"| O2["Recursive Crawler<br/>smbclient.scandir / REST"]
        O2 -->|"Hours to days per run<br/>Forces Transaction Optimized tier"| O3["Stale Elasticsearch Index"]
    end

    subgraph NEW["After: Azure Files Change Feed (Scales Only with Changed Files)"]
        direction LR
        N1["Azure File Share<br/>SMB & File REST"] -->|"~60-130s async Avro log"| N2["$fileschangefeed-&lt;GUID&gt;<br/>System Blob Container"]
        N2 -->|"4 HTTP reqs<br/>Only changed FileIds"| N3["Tuned Python Connector<br/>AKS Workload Identity"]
        N3 -->|"Bulk upsert & delete<br/>in seconds"| N4["Fresh Elasticsearch Index<br/>(Hot, Cool, or HDD Prov v2)"]
    end

    style OLD fill:#fff5f5,stroke:#cf222e,color:#1f2328
    style NEW fill:#f0fff4,stroke:#1a7f37,color:#1f2328
```

## How keyless authentication works (Two Locked Rooms)

Even though your file share and its hidden Change Feed log live inside the same Azure storage account, Azure protects them behind two separate endpoints (`*.file.core.windows.net` and `*.blob.core.windows.net`). With `allowSharedKeyAccess = false`, your AKS Workload Identity (or Managed Identity) needs **three read-only Microsoft Entra ID roles** on the storage account:

1. **`Reader`** to call `Get Share Properties` and discover `$fileschangefeed-<GUID>`.
2. **`Storage File Data Privileged Reader`** to download changed files over File REST (requires header `x-ms-file-request-intent: backup`).
3. **`Storage Blob Data Reader`** to read Avro change logs from `$fileschangefeed-<GUID>` (omitting this role returns `HTTP 403`).

```mermaid
sequenceDiagram
    autonumber
    participant Pod as AKS Connector Pod<br/>(Workload Identity)
    participant Entra as Microsoft Entra ID
    participant File as Room 1: File Share<br/>(*.file.core.windows.net)
    participant Blob as Room 2: Change Feed<br/>(*.blob.core.windows.net)
    participant ES as Elasticsearch Index

    Pod->>Entra: Request short-lived OAuth Bearer token (no Shared Key)
    Entra-->>Pod: Return 1-hour Bearer token
    Pod->>File: GET /share?restype=share (Role: Reader)
    File-->>Pod: Header returns $fileschangefeed-GUID container name
    Pod->>Blob: Read meta/reset-latest.json + new Avro chunks (Role: Blob Data Reader)
    Blob-->>Pod: Return only recent create, edit, rename, ACL, delete events
    Note over Pod: Resolve FileId to Path in SQLite and dedupe burst edits
    Pod->>File: GET only changed files (Role: File Priv Reader + backup header)
    File-->>Pod: Return updated file bytes
    Pod->>ES: POST /_bulk (upsert modified docs by FileId, delete removed docs)
    ES-->>Pod: HTTP 200 OK (all indexed cleanly)
    Note over Pod: Commit SQLite chunk cursor only after Elasticsearch confirms
```

## How the tuned v2 pipeline handles real-world edge cases (80.9x speedup)

Live testing uncovered four subtle Change Feed behaviors that naive consumers miss, plus four tuning refinements that cut burst-sync time from **50.89 s down to 0.63 s** (`795 docs/sec`) and cut storage GET requests by **44.4%**:

```mermaid
flowchart LR
    A["New Avro Chunks<br/>(Chunk Cursor)"] --> B["Coalesce by FileId<br/>3x burst writes -> 1 GET<br/>(-44.4% requests)"]
    B --> C["SQLite WAL Catalog<br/>FileId <-> FullFilePath"]
    C --> D1["Empty write paths<br/>RestWrite / SmbExtend<br/>resolved by FileId"]
    C --> D2["Parent folder rename<br/>& dir ACL updates<br/>cascaded to children"]
    C --> D3["Overwrite-rename<br/>evicts replaced FileId<br/>(0 zombie duplicates)"]
    D1 --> E["16-Worker Pooled<br/>Concurrent Fetch"]
    D2 --> E
    D3 --> E
    E --> F["Elasticsearch _bulk<br/>(_id = FileId)"]

    style B fill:#ddf4ff,stroke:#0969da,color:#1f2328
    style C fill:#fff8c5,stroke:#bf8700,color:#1f2328
    style F fill:#dafbe1,stroke:#1a7f37,color:#1f2328
```

## Measured in-region benchmark and monthly cost impact (`eastus2euap`, 1.5 ms RTT)

### Discovery performance (10,000 nested files, 510 folders, 1% churn)

| Method | Discovery Time | Discovery Ops | Notes |
| --- | --- | --- | --- |
| Recursive SMB 1-thread walk (`smbclient.scandir`) | `7.39 s` | `510` | Scales linearly `O(N)` (~51 hrs at 250M files) |
| Recursive File REST walk (8T + per-file ACL `HEAD`) | `20.00 s` | `10,510` | Heavy list and read transaction overhead |
| **Change Feed connector (`StandardV2_LRS`, HDD Prov v2)** | **`0.28 s`** | **`4`** | **26x faster discovery; `0.65 s` full 1% sync** |
| **Change Feed connector (`Standard_LRS`, keyless Entra)** | **`0.33 s`** | **`4`** | **Zero Shared Keys; 1.9x smaller Avro logs than Blob** |

### Estimated monthly cost savings (`eastus2` retail rates)

Eliminating full directory walks removes the `$0.0813 / 10K` Hot and Cool List transaction penalty, unlocking cheaper storage tiers and smaller crawler compute (Change Feed Avro logs cost just `$0.02` to `$0.15/month`):

| Tier | Workload Profile | Existing Full Crawl / mo | With Change Feed (Hot ZRS / HDD Prov v2) | Monthly Savings |
| --- | --- | --- | --- | --- |
| **Starter** | `500 GiB`, `100k` files, LRS | `$61` | `$18` (cron) / `$43` (B2s) | **`-29%` to `-71%`** |
| **Mid-Scale** | `10 TiB`, `10M` files, ZRS + PEs | `$983` | `$370` (Hot ZRS) / `$308` (HDD Prov v2) | **`-62%` to `-69%`** |
| **Large-Scale** | `100 TiB`, `100M` files, ZRS + PEs | `$8,585` | `$3,404` (Hot) / `$1,668` (HDD Prov v2) | **`-60%` to `-81%`** |

## Folder layout

```text
Workloads/ai-search/elastic-changefeed-aks/
├── README.md
├── Dockerfile
├── requirements.txt
├── install/
│   ├── deploy.sh                 # Parameterized 3-role Entra RBAC + AKS CronJob setup
│   └── elastic-cf-cronjob.yaml   # Kubernetes CronJob + PVC for SQLite catalog
└── scripts/
    ├── elastic_cf_sync.py        # Tuned v2 Change Feed -> Elasticsearch sync engine
    └── verify-sync.sh            # End-to-end health & document count check
```

## Quickstart

1. Enable Azure Files change feed on your storage account and file share (see [Enable change feed](https://learn.microsoft.com/en-us/azure/storage/files/storage-files-change-feed#enable-and-configure-change-feed)).
2. Export your target environment variables and deploy the three Entra RBAC roles plus the AKS `CronJob`:

```bash
export RESOURCE_GROUP="rg-azurefiles-changefeed"
export STORAGE_ACCOUNT="stcfstdlrs01"
export FILE_SHARE="cf-search-test"
export ELASTIC_URL="https://my-elasticsearch:9200"
export ELASTIC_INDEX="azurefiles-search"
export MANAGED_IDENTITY_CLIENT_ID="<workload-identity-client-id>"
export MANAGED_IDENTITY_PRINCIPAL_ID="<workload-identity-object-id>"
export CONNECTOR_IMAGE="<your-acr>.azurecr.io/elastic-cf-connector:v1"

./install/deploy.sh
```

3. Verify indexed documents and checkpoint state:

```bash
./scripts/verify-sync.sh "$ELASTIC_URL" "$ELASTIC_INDEX"
```

## Private network checklist

When your storage account disables public network access, provision **two** Private Endpoints in your VNet: one for the `file` subresource (`*.file.core.windows.net`) and one for the `blob` subresource (`*.blob.core.windows.net`, which serves `$fileschangefeed-<GUID>`).
