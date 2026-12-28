"""Two-node AKS correctness check using the native Daft runner per worker."""

import errno
import hashlib
import json
import os
import sys
from contextlib import chdir
from pathlib import Path

import daft

from smoke import process, seed, verify


def fingerprint(path: Path) -> dict[str, int | str]:
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def thumbnails(folder: Path) -> dict[str, str | None]:
    rows = daft.read_parquet(str(folder)).to_pylist()
    return {
        row["name"]: hashlib.sha256(row["thumbnail"]).hexdigest()
        if row["thumbnail"] is not None else None
        for row in rows
    }


def prepare(root: Path) -> None:
    root.mkdir()
    images = root / "images"
    images.mkdir()
    for rank in range(2):
        (root / f"part-{rank}").mkdir()
    with chdir(images):
        expected = seed()
        process(list(expected), "../reference")
        verify("../reference", expected)
        manifest = {name: {**fingerprint(Path(name)), "shade": value} for name, value in expected.items()}
        Path("manifest.json").write_text(json.dumps(manifest, sort_keys=True))
    print(json.dumps({"reference_rows": len(expected), "daft": daft.__version__}))


def work(rank: int) -> None:
    with chdir("/images"):
        mount = next(line for line in Path("/proc/mounts").read_text().splitlines()
                     if line.split()[1] == "/images")
        fs, options = mount.split()[2:4]
        if fs != "nfs4" or "ro" not in options.split(","):
            raise RuntimeError("Expected a read-only NFS mount at /images")
        try:
            Path(f"probe-{rank}").touch(exist_ok=False)
        except OSError as exc:
            if exc.errno != errno.EROFS:
                raise
        else:
            raise RuntimeError("Input unexpectedly writable")
        manifest = json.loads(Path("manifest.json").read_text())
        for name, entry in manifest.items():
            if fingerprint(Path(name)) != {"bytes": entry["bytes"], "sha256": entry["sha256"]}:
                raise ValueError(f"Input changed: {name}")
        names = sorted(manifest)[rank::2]
        process(names, "/output/rows")
        verify("/output/rows", {k: manifest[k]["shade"] for k in names})
        receipt = {"node": os.environ["NODE_NAME"], "rank": rank, "ids": names,
                   "input_checks": len(manifest), "write_probe": "EROFS",
                   "filesystem": fs, "daft": daft.__version__}
        Path("/output/receipt.json").write_text(json.dumps(receipt))
        print(json.dumps(receipt))


def compare(root: Path) -> None:
    manifest = json.loads((root / "images" / "manifest.json").read_text())
    expected = {name: entry["shade"] for name, entry in manifest.items()}
    reference = thumbnails(root / "reference")
    verify(str(root / "reference"), expected)
    workers = []
    for rank in range(2):
        part = root / f"part-{rank}"
        receipt = json.loads((part / "receipt.json").read_text())
        names = sorted(expected)[rank::2]
        if (receipt["rank"] != rank or receipt["ids"] != names or not receipt["node"]
                or receipt["input_checks"] != len(expected) or receipt["write_probe"] != "EROFS"
                or receipt["filesystem"] != "nfs4"):
            raise ValueError("Unexpected partition or mount checks")
        verify(str(part / "rows"), {name: expected[name] for name in names})
        if thumbnails(part / "rows") != {name: reference[name] for name in names}:
            raise ValueError("Distributed thumbnail bytes differ from reference")
        workers.append(receipt)
    if workers[0]["node"] == workers[1]["node"]:
        raise ValueError("Both partitions ran on one node")
    print(json.dumps({"matched_rows": len(reference), "rejected": [k for k, v in reference.items() if v is None],
                      "workers": workers}))


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["seed"]:
            prepare(Path("/lab") / os.environ["RUN"])
        case ["worker", rank] if rank in {"0", "1"}:
            work(int(rank))
        case ["verify"]:
            compare(Path("/lab") / os.environ["RUN"])
        case _:
            raise SystemExit("Expected seed, worker 0, worker 1 or verify")
