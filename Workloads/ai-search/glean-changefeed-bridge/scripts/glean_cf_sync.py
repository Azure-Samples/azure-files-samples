"""
Keyless Glean Indexing API v1 Bridge for Azure Files Change Feed (Tuned v2).

Authentication split:
  - Azure side: DefaultAzureCredential (allowSharedKeyAccess=false) with 3 read-only RBAC roles:
      1. Reader (share discovery)
      2. Storage File Data Privileged Reader (with x-ms-file-request-intent: backup)
      3. Storage Blob Data Reader ($fileschangefeed-<GUID> Avro logs)
  - Glean side: Dedicated Glean Indexing API Bearer Token (GLEAN_INDEXING_TOKEN).
    Set DRY_RUN=true to validate Azure auth and print payloads without posting to Glean.
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import time
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import fastavro
import requests
from azure.identity import DefaultAzureCredential

API_VERSION = "2026-02-06"
STORAGE_SCOPE = "https://storage.azure.com/.default"


@dataclass
class DeltaItem:
    action: str  # "upsert" | "delete" | "acl_refresh"
    file_id: str
    path: str
    reason: str
    protocol: str
    event_time: str
    etag: str
    acl_dirty: bool = False
    cascaded: bool = False


class KeylessGleanChangeFeedBridge:
    def __init__(
        self,
        storage_account: str,
        share_name: str,
        glean_server_url: str,
        glean_datasource: str,
        glean_indexing_token: Optional[str] = None,
        db_path: str = "/data/glean_changefeed_catalog.db",
        workers: int = 16,
        dry_run: bool = False,
    ) -> None:
        self.sa = storage_account
        self.share = share_name
        self.glean_url = glean_server_url.rstrip("/")
        self.datasource = glean_datasource
        self.workers = workers
        self.dry_run = dry_run

        cred = DefaultAzureCredential()
        azure_token = cred.get_token(STORAGE_SCOPE).token

        adapter = requests.adapters.HTTPAdapter(pool_connections=workers * 2, pool_maxsize=workers * 2)
        self.file_sess = requests.Session()
        self.file_sess.mount("https://", adapter)
        self.file_sess.headers.update(
            {
                "Authorization": f"Bearer {azure_token}",
                "x-ms-version": API_VERSION,
                "x-ms-file-request-intent": "backup",
            }
        )

        self.blob_sess = requests.Session()
        self.blob_sess.mount("https://", adapter)
        self.blob_sess.headers.update(
            {"Authorization": f"Bearer {azure_token}", "x-ms-version": API_VERSION}
        )

        self.glean_sess = requests.Session()
        self.glean_sess.mount("https://", adapter)
        if glean_indexing_token:
            self.glean_sess.headers["Authorization"] = f"Bearer {glean_indexing_token}"
        self.glean_sess.headers["Content-Type"] = "application/json"

        self.conn = sqlite3.connect(db_path)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS items (
                file_id TEXT PRIMARY KEY,
                path TEXT NOT NULL,
                is_dir INTEGER NOT NULL,
                etag TEXT,
                updated_at TEXT
            )
            """
        )
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_items_path ON items(path)")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS checkpoints (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self.conn.commit()

    def _get_ckpt(self, key: str, default: str = "") -> str:
        row = self.conn.execute("SELECT value FROM checkpoints WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def _set_ckpt(self, key: str, value: str) -> None:
        self.conn.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?)", (key, value))

    def discover_container(self) -> str:
        r = self.file_sess.get(
            f"https://{self.sa}.file.core.windows.net/{self.share}",
            params={"restype": "share"},
            timeout=30,
        )
        r.raise_for_status()
        if r.headers.get("x-ms-file-enable-change-feed", "False").lower() != "true":
            raise RuntimeError(f"Change Feed is not enabled on {self.sa}/{self.share}")
        return r.headers["x-ms-file-blob-container-for-xfiles-change-feed"]

    def check_reset(self, container: str) -> bool:
        r = self.blob_sess.get(
            f"https://{self.sa}.blob.core.windows.net/{container}/meta/reset-latest.json",
            timeout=30,
        )
        if r.status_code == 404:
            return False
        r.raise_for_status()
        reset_id = json.loads(r.content.decode("utf-8-sig")).get("latestResetId", "")
        prev = self._get_ckpt("latestResetId")
        if reset_id and reset_id != prev:
            self._set_ckpt("latestResetId", reset_id)
            self._set_ckpt("chunk_offsets", "{}")
            self.conn.commit()
            return True
        return False

    def list_avro_chunks(self, container: str) -> List[str]:
        blobs: List[str] = []
        marker = None
        while True:
            params = {"restype": "container", "comp": "list", "prefix": "log/"}
            if marker:
                params["marker"] = marker
            r = self.blob_sess.get(
                f"https://{self.sa}.blob.core.windows.net/{container}",
                params=params,
                timeout=30,
            )
            r.raise_for_status()
            root = ET.fromstring(r.text)
            for b in root.findall(".//Blob/Name"):
                if b.text and b.text.endswith(".avro"):
                    blobs.append(b.text)
            nm = root.find("NextMarker")
            if nm is not None and nm.text:
                marker = nm.text
            else:
                break
        return sorted(blobs)

    def _apply_record(self, rec: dict, pending: Dict[str, DeltaItem]) -> None:
        reason = rec.get("Reason", "")
        if reason in ("ControlEvent", "UnknownEventType", "RESET"):
            return
        data = rec.get("Data") or {}
        fid = str(data.get("FileId") or "")
        if not fid or fid == "0":
            return
        is_dir = str(data.get("IsDirectory", "false")).lower() == "true"
        path = (data.get("FullFilePath") or "").strip("/")
        new_path = (data.get("NewFullFilePath") or "").strip("/")
        etag = str(data.get("Etag") or "")
        ev_time = str(rec.get("EventTime") or "")
        proto = str(rec.get("Protocol") or "")

        cur = self.conn.cursor()
        if not path:
            row = cur.execute("SELECT path, is_dir FROM items WHERE file_id=?", (fid,)).fetchone()
            if not row:
                return
            path, is_dir = row[0], bool(row[1])

        if reason in ("RestCreate", "SmbCreate", "RestCreateTruncate", "SmbCreateTruncate", "RestWrite", "SmbWrite", "SmbExtend"):
            cur.execute("INSERT OR REPLACE INTO items VALUES (?,?,?,?,?)", (fid, path, 1 if is_dir else 0, etag, ev_time))
            if not is_dir:
                prev_acl = pending[fid].acl_dirty if fid in pending else False
                pending[fid] = DeltaItem("upsert", fid, path, reason, proto, ev_time, etag, acl_dirty=prev_acl)

        elif reason in ("RestRename", "SmbRename"):
            target = new_path or path
            replaced = cur.execute("SELECT file_id, is_dir FROM items WHERE path=? AND file_id!=?", (target, fid)).fetchone()
            if replaced:
                old_fid, old_dir = replaced[0], bool(replaced[1])
                cur.execute("DELETE FROM items WHERE file_id=?", (old_fid,))
                if not old_dir:
                    pending[old_fid] = DeltaItem("delete", old_fid, target, f"{reason}(overwrite_evict)", proto, ev_time, etag)

            cur.execute("INSERT OR REPLACE INTO items VALUES (?,?,?,?,?)", (fid, target, 1 if is_dir else 0, etag, ev_time))
            if is_dir:
                prefix = path + "/"
                for c_fid, c_path, c_dir in cur.execute("SELECT file_id, path, is_dir FROM items WHERE path LIKE ?", (prefix + "%",)).fetchall():
                    c_new = target + "/" + c_path[len(prefix):]
                    cur.execute("UPDATE items SET path=?, updated_at=? WHERE file_id=?", (c_new, ev_time, c_fid))
                    if not c_dir:
                        pending[c_fid] = DeltaItem("upsert", c_fid, c_new, f"{reason}(dir_cascade)", proto, ev_time, etag, cascaded=True)
            else:
                pending[fid] = DeltaItem("upsert", fid, target, reason, proto, ev_time, etag)

        elif reason in ("RestDelete", "SmbDelete"):
            cur.execute("DELETE FROM items WHERE file_id=?", (fid,))
            if not is_dir:
                pending[fid] = DeltaItem("delete", fid, path, reason, proto, ev_time, etag)

        elif reason in ("RestSetSecurityInfo", "SetSecurityInfo", "RestSetInfo", "SetInfo"):
            cur.execute("UPDATE items SET etag=?, updated_at=? WHERE file_id=?", (etag, ev_time, fid))
            if is_dir:
                prefix = path + "/"
                for c_fid, c_path in cur.execute("SELECT file_id, path FROM items WHERE path LIKE ? AND is_dir=0", (prefix + "%",)).fetchall():
                    if c_fid in pending:
                        pending[c_fid].acl_dirty = True
                    else:
                        pending[c_fid] = DeltaItem("acl_refresh", c_fid, c_path, f"{reason}(dir_acl_cascade)", proto, ev_time, etag, acl_dirty=True, cascaded=True)
            else:
                if fid in pending:
                    pending[fid].acl_dirty = True
                else:
                    pending[fid] = DeltaItem("acl_refresh", fid, path, reason, proto, ev_time, etag, acl_dirty=True)

    def _download_file(self, item: DeltaItem) -> Tuple[DeltaItem, Optional[str]]:
        enc = "/".join(urllib.parse.quote(seg, safe="") for seg in item.path.split("/"))
        r = self.file_sess.get(f"https://{self.sa}.file.core.windows.net/{self.share}/{enc}", timeout=30)
        if r.status_code == 404:
            return item, None
        r.raise_for_status()
        return item, r.content.decode("utf-8", errors="replace")

    def run_once(self) -> dict:
        t0 = time.perf_counter()
        container = self.discover_container()
        if self.check_reset(container):
            raise RuntimeError("Change Feed RESET detected: run Glean /bulkindexdocuments baseline before resuming.")

        offsets: Dict[str, int] = json.loads(self._get_ckpt("chunk_offsets", "{}"))
        last_chunk = max(offsets.keys()) if offsets else ""
        chunks = [c for c in self.list_avro_chunks(container) if c >= last_chunk]

        pending: Dict[str, DeltaItem] = {}
        new_events = 0
        for chunk in chunks:
            raw = self.blob_sess.get(f"https://{self.sa}.blob.core.windows.net/{container}/{chunk}", timeout=60).content
            skip = offsets.get(chunk, 0)
            count = 0
            for idx, rec in enumerate(fastavro.reader(io.BytesIO(raw))):
                count += 1
                if idx < skip:
                    continue
                new_events += 1
                self._apply_record(rec, pending)
            offsets[chunk] = count

        upserts = [it for it in pending.values() if it.action != "delete"]
        deletes = [it for it in pending.values() if it.action == "delete"]

        fetched: List[Tuple[DeltaItem, Optional[str]]] = []
        if upserts:
            with ThreadPoolExecutor(max_workers=self.workers) as ex:
                fetched = list(ex.map(self._download_file, upserts))

        docs_payload = []
        delete_ids = [d.file_id for d in deletes]
        for item, body in fetched:
            if body is None:
                delete_ids.append(item.file_id)
                continue
            docs_payload.append(
                {
                    "datasource": self.datasource,
                    "objectType": "File",
                    "id": item.file_id,
                    "title": os.path.basename(item.path),
                    "viewURL": f"https://{self.sa}.file.core.windows.net/{self.share}/{item.path}",
                    "body": {"mimeType": "text/plain", "textContent": body},
                    "permissions": {"allowAnonymousAccess": False},
                    "customProperties": [
                        {"name": "azureFilesPath", "value": item.path},
                        {"name": "aclRefreshRequired", "value": str(item.acl_dirty).lower()},
                    ],
                }
            )

        if not self.dry_run:
            # Batch POST /api/index/v1/indexdocuments (100 docs per batch)
            for i in range(0, len(docs_payload), 100):
                r_idx = self.glean_sess.post(
                    f"{self.glean_url}/api/index/v1/indexdocuments",
                    json={"datasource": self.datasource, "documents": docs_payload[i:i + 100]},
                    timeout=60,
                )
                r_idx.raise_for_status()
            # POST /api/index/v1/deletedocument for removed or overwritten items
            for fid in delete_ids:
                r_del = self.glean_sess.post(
                    f"{self.glean_url}/api/index/v1/deletedocument",
                    json={"datasource": self.datasource, "objectType": "File", "id": fid},
                    timeout=30,
                )
                r_del.raise_for_status()

            self._set_ckpt("chunk_offsets", json.dumps(offsets))
            self.conn.commit()

        return {
            "dry_run": self.dry_run,
            "container": container,
            "new_events": new_events,
            "documents_indexed": len(docs_payload),
            "documents_deleted": len(delete_ids),
            "elapsed_sec": round(time.perf_counter() - t0, 3),
        }


if __name__ == "__main__":
    bridge = KeylessGleanChangeFeedBridge(
        storage_account=os.environ["STORAGE_ACCOUNT"],
        share_name=os.environ["FILE_SHARE"],
        glean_server_url=os.environ.get("GLEAN_SERVER_URL", "https://example-be.glean.com"),
        glean_datasource=os.environ.get("GLEAN_DATASOURCE", "azurefiles_cf"),
        glean_indexing_token=os.environ.get("GLEAN_INDEXING_TOKEN"),
        db_path=os.environ.get("STATE_DB_PATH", "/data/glean_changefeed_catalog.db"),
        workers=int(os.environ.get("FETCH_WORKERS", "16")),
        dry_run=os.environ.get("DRY_RUN", "false").lower() == "true",
    )
    print(json.dumps(bridge.run_once(), indent=2))
