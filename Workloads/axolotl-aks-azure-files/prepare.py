import json
from pathlib import Path

from huggingface_hub import snapshot_download

with Path("/local/examples.jsonl").open("w") as stream:
    for i in range(256):
        row = {
            "instruction": "Return the sum of the following integers.",
            "input": " ".join(str((i + j) % 100) for j in range(96)),
            "output": str(sum((i + j) % 100 for j in range(96))),
        }
        print(json.dumps(row), file=stream)

snapshot_download(
    "Qwen/Qwen2.5-7B",
    revision="d149729398750b98c0af14eb82c78cfe92750796",
    local_dir="/local/qwen",
    allow_patterns=["*.json", "*.safetensors", "merges.txt"],
    max_workers=3,
)
