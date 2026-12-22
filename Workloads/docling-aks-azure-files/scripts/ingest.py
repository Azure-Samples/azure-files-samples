"""CPU conversion and verification for the isolated, synthetic Lab 13 corpus."""

import argparse
import hashlib
import json
import os
import time
from importlib.metadata import version
from pathlib import Path


def fixture(i, revision):
    marker = f"POLICY-{i:03d}-REV-{revision}"
    if i % 2:
        return f"{i:03d}.md", f"# Benefits\n\nReference {marker}\n\nAnnual allowance: {100+i} units.\n"
    return f"{i:03d}.html", (
        "<!doctype html><html><body><h1>Travel</h1>"
        f"<p>Reference {marker}</p><p>Meal allowance: {100+i} units.</p></body></html>"
    )


def seed(source, changed):
    if not changed:
        source.mkdir()
    for i in ([2, 7, 24] if changed else range(24)):
        name, body = fixture(i, 2 if changed and i != 24 else 1)
        (source / name).write_text(body, encoding="utf-8")


def convert(source, derived, worker, count):
    from docling.datamodel.base_models import ConversionStatus, InputFormat
    from docling.document_converter import DocumentConverter

    converter = DocumentConverter(allowed_formats=[InputFormat.HTML, InputFormat.MD])
    engine = f"{version('docling-slim')}/{version('docling-core')}"
    derived.mkdir(exist_ok=True)
    converted, skipped = [], []
    start = time.perf_counter()
    for path in sorted(source.iterdir()):
        if path.suffix not in {".html", ".md"} or (int(path.stem) // 2) % count != worker:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        target = derived / f"{path.name}.json"
        if target.exists():
            old = json.loads(target.read_text(encoding="utf-8"))
            if old["sha256"] == digest and old["engine"] == engine:
                skipped.append(path.name)
                continue
        result = converter.convert(path)
        if result.status != ConversionStatus.SUCCESS:
            raise RuntimeError(f"{path.name}: {result.status}")
        record = dict(source=path.name, sha256=digest, engine=engine,
                      markdown=result.document.export_to_markdown(),
                      document=result.document.export_to_dict())
        temp = target.with_suffix(".tmp")
        temp.write_text(json.dumps(record), encoding="utf-8")
        os.replace(temp, target)
        converted.append(path.name)
    return dict(worker=worker, engine=engine, seconds=round(time.perf_counter() - start, 4),
                converted=converted, skipped=skipped)


def verify(source, derived, changed):
    n = 25 if changed else 24
    if len(list(derived.iterdir())) != n:
        raise RuntimeError("Missing or unexpected outputs")
    for i in range(n):
        revision = 2 if changed and i in (2, 7) else 1
        name, _ = fixture(i, revision)
        item = json.loads((derived / f"{name}.json").read_text(encoding="utf-8"))
        marker = f"POLICY-{i:03d}-REV-{revision}"
        if (item["source"] != name or marker not in item["markdown"]
                or marker not in json.dumps(item["document"]["texts"])
                or item["sha256"] != hashlib.sha256((source / name).read_bytes()).hexdigest()):
            raise RuntimeError(f"Incorrect conversion: {name}")
    return {"verified": n}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["seed", "convert", "verify"])
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--changed", action="store_true")
    parser.add_argument("--worker", type=int, default=0)
    parser.add_argument("--count", type=int, default=1)
    args = parser.parse_args()
    if not 0 <= args.worker < args.count:
        parser.error("Worker index must be in [0, count)")
    source = args.root / "source" / "lab13"
    derived = args.root / "derived" / "lab13"
    if args.root == Path("/"):
        mounts = {r[1]: (r[2], r[3].split(",")[0]) for r in
                  (line.split() for line in Path("/proc/mounts").read_text().splitlines())}
        modes = ("ro", "rw") if args.action == "convert" else ("rw", "ro")
        if (mounts["/source"], mounts["/derived"]) != (("cifs", modes[0]), ("cifs", modes[1])):
            raise RuntimeError("Expected separate CIFS mounts with role-specific permissions")
    if args.action == "seed":
        seed(source, args.changed)
        print(json.dumps({"changed": args.changed}))
    elif args.action == "convert":
        print(json.dumps(convert(source, derived, args.worker, args.count)))
    else:
        print(json.dumps(verify(source, derived, args.changed)))
