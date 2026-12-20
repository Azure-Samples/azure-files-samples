"""
Standalone Elasticsearch Custom Connector for Azure Files Change Feed (Tuned v2).

Features:
  - 100% keyless Entra ID authentication (DefaultAzureCredential) requiring 3 read-only roles:
      1. Reader (share properties discovery)
      2. Storage File Data Privileged Reader (with x-ms-file-request-intent: backup)
      3. Storage Blob Data Reader ($fileschangefeed-<GUID> Avro log container)
  - Chunk-level cursor checkpointing + SQLite WAL FileId <-> Path catalog
  - FileId write coalescing (deduplicates burst edits before downloading bytes)
  - Persistent HTTPS connection pool + 16 concurrent file-fetch workers
  - Full handling of empty paths, parent dir renames, dir ACL cascades, and overwrite-rename zombies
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


class TunedElasticChangeFeedSync:
    def __init__(
        self,
        storage_account: str,
        share_name: str,
        elastic_url: str,
        elastic_index: str,
        elastic_api_key: Optional[str] = None,
        db_path: str = "/data/changefeed_catalog.db",
        workers: int = 16,
    ) -> None:
        self.sa = storage_account
        self.share = share_name
        self.es_url = elastic_url.rstrip("/")
        self.es_index = elastic_index
        self.workers = workers

        cred = DefaultAzureCredential()
        token = cred.get_token(STORAGE_SCOPE).token

        adapter = requests.adapters.HTTPAdapter(pool_connections=workers * 2, pool_maxsize=workers * 2)
        self.file_sess = requests.Session()
        self.file_sess.mount("https://", adapter)
        self.file_sess.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "x-ms-version": API_VERSION,
                "x-ms-file-request-intent": "backup",
            }
        )

        self.blob_sess = requests.Session()
        self.blob_sess.mount("https://", adapter)
        self.blob_sess.headers.update(
            {"Authorization": f"Bearer {token}", "x-ms-version": API_VERSION}
        )

        self.es_sess = requests.Session()
        self.es_sess.mount("http://", adapter)
        self.es_sess.mount("https://", adapter)
        if elastic_api_key:
            self.es_sess.headers["Authorization"] = f"ApiKey {elastic_api_key}"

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
            raise RuntimeError("Change Feed RESET detected: perform a full baseline recrawl before resuming incremental sync.")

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

        # Concurrent pooled download of unique modified files only
        fetched: List[Tuple[DeltaItem, Optional[str]]] = []
        if upserts:
            with ThreadPoolExecutor(max_workers=self.workers) as ex:
                fetched = list(ex.map(self._download_file, upserts))

        # Build Elasticsearch Bulk NDJSON payload
        ndjson_lines: List[str] = []
        for d in deletes:
            ndjson_lines.append(json.dumps({"delete": {"_index": self.es_index, "_id": d.file_id}}))
        for item, body in fetched:
            if body is None:
                ndjson_lines.append(json.dumps({"delete": {"_index": self.es_index, "_id": item.file_id}}))
                continue
            ndjson_lines.append(json.dumps({"index": {"_index": self.es_index, "_id": item.file_id}}))
            ndjson_lines.append(
                json.dumps(
                    {
                        "file_id": item.file_id,
                        "path": item.path,
                        "url": f"https://{self.sa}.file.core.windows.net/{self.share}/{item.path}",
                        "body": body,
                        "etag": item.etag,
                        "protocol": item.protocol,
                        "last_reason": item.reason,
                        "acl_refresh_required": item.acl_dirty,
                        "updated_at": item.event_time,
                    }
                )
            )

        if ndjson_lines:
            payload = "\n".join(ndjson_lines) + "\n"
            r_bulk = self.es_sess.post(
                f"{self.es_url}/_bulk",
                headers={"Content-Type": "application/x-ndjson"},
                data=payload.encode("utf-8"),
                timeout=60,
            )
            r_bulk.raise_for_status()
            if r_bulk.json().get("errors"):
                raise RuntimeError(f"Elasticsearch bulk indexing returned errors: {r_bulk.text[:400]}")

        # Commit SQLite catalog & checkpoint ONLY after Elasticsearch confirms bulk commit!
        self._set_ckpt("chunk_offsets", json.dumps(offsets))
        self.conn.commit()
        elapsed = round(time.perf_counter() - t0, 3)
        return {
            "container": container,
            "new_events": new_events,
            "upserts": len(upserts),
            "deletes": len(deletes),
            "elapsed_sec": elapsed,
        }


if __name__ == "__main__":
    syncer = TunedElasticChangeFeedSync(
        storage_account=os.environ["STORAGE_ACCOUNT"],
        share_name=os.environ["FILE_SHARE"],
        elastic_url=os.environ["ELASTIC_URL"],
        elastic_index=os.environ.get("ELASTIC_INDEX", "azurefiles-search"),
        elastic_api_key=os.environ.get("ELASTIC_API_KEY"),
        db_path=os.environ.get("STATE_DB_PATH", "/data/changefeed_catalog.db"),
        workers=int(os.environ.get("FETCH_WORKERS", "16")),
    )
    summary = syncer.run_once()
    print(json.dumps(summary, indent=2))
