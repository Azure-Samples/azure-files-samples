"""Use local temporary directories or the dedicated AKS smoke-test namespace."""

import argparse
import json
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

script = Path(__file__).resolve().parents[1] / "scripts" / "ingest.py"
parser = argparse.ArgumentParser()
parser.add_argument("--context", help="AKS context; omit to run locally")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
if args.output.exists():
    parser.error("Use a new output file")


def execute(pod, *params):
    if args.context:
        command = [*kubectl, "exec", "-i", pod, "--", "python", "-", *params]
    else:
        command = [sys.executable, str(script), "--root", root, *params]
    proc = subprocess.run(command, input=script.read_bytes() if args.context else None,
                          stdout=subprocess.PIPE, check=True, timeout=180)
    return json.loads(proc.stdout)


def worker(i):
    return execute(f"converter-{i}", "convert", "--worker", str(i), "--count", "2")


report = {"mode": "AKS SMB" if args.context else "local", "runs": []}
if args.context:
    kubectl = ["kubectl", "--context", args.context, "-n", "docling-lab13"]
    nodes = [subprocess.check_output([*kubectl, "get", "pod", f"converter-{i}",
                                      "-o", "jsonpath={.spec.nodeName}"], text=True) for i in range(2)]
    if not all(nodes) or len(set(nodes)) != 2:
        raise RuntimeError("Expected two distinct nodes")
    report["nodes"] = nodes

with tempfile.TemporaryDirectory() as root, ThreadPoolExecutor(2) as pool:
    for directory in ("source", "derived"):
        (Path(root) / directory).mkdir()
    execute("fixtures", "seed")
    for phase, expected in [("initial", 24), ("unchanged", 0), ("edited", 3)]:
        if phase == "edited":
            execute("fixtures", "seed", "--changed")
        if args.context:
            time.sleep(2)  # Allow the configured one-second SMB attribute cache to expire.
        start = time.perf_counter()
        workers = list(pool.map(worker, range(2)))
        elapsed = round(time.perf_counter() - start, 3)
        converted = [f for w in workers for f in w["converted"]]
        skipped = [f for w in workers for f in w["skipped"]]
        total = 25 if phase == "edited" else 24
        if (len(converted) != expected or len(skipped) != total - expected
                or len(set(converted + skipped)) != total
                or (phase == "edited" and sorted(converted) != ["002.html", "007.md", "024.html"])):
            raise RuntimeError(f"Unexpected partition or conversion results: {workers}")
        verified = execute("fixtures", "verify", *(["--changed"] if phase == "edited" else []))
        row = dict(phase=phase, wall_seconds=elapsed, converted=len(converted), skipped=len(skipped),
                   **verified, workers=workers)
        report["runs"].append(row)
        print(phase, elapsed, "seconds,", len(converted), "converted,", verified["verified"], "verified")
with args.output.open("x", encoding="utf-8") as stream:
    json.dump(report, stream, indent=2)
    stream.write("\n")
