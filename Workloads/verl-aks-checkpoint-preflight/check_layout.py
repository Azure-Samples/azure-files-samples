"""Check a stopped, synchronous, actor-only verl PPO v1 run before restore."""

import argparse
import json
import re
from pathlib import Path


def check_layout(root: Path, step: int, workers: int) -> Path:
    if workers < 1 or step < 1:
        raise ValueError("Expected a positive step and worker count")
    tracker = (root / "latest_checkpointed_iteration.txt").read_text().strip()
    if tracker != str(step):
        raise ValueError(f"Expected tracker {step}, found {tracker!r}")

    folder = root / f"global_step_{step}"
    actor = folder / "actor"
    config = json.loads((actor / "fsdp_config.json").read_text())
    if not isinstance(config, dict) or config.get("world_size") != workers:
        raise ValueError(f"Expected world_size={workers} in {actor}")
    if (folder / "critic").exists():
        raise ValueError("This check only covers actor-only runs")

    expected = {
        f"{kind}_world_size_{workers}_rank_{rank}.pt"
        for kind in ("model", "optim", "extra_state")
        for rank in range(workers)
    }
    actual = {
        item.name for item in actor.iterdir()
        if re.fullmatch(r"(model|optim|extra_state)_world_size_\d+_rank_\d+\.pt", item.name)
    }
    if actual != expected:
        raise ValueError(f"Missing {sorted(expected - actual)}; unexpected {sorted(actual - expected)}")
    for path in [folder / "data.pt", *(actor / name for name in sorted(expected))]:
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"Missing or empty file: {path}")
    return folder


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--step", required=True, type=int)
    parser.add_argument("--workers", required=True, type=int, help="FSDP rank count, not node count")
    args = parser.parse_args()
    try:
        result = check_layout(args.root, args.step, args.workers)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Layout only: {result}. Contents and training continuity are not verified.")
