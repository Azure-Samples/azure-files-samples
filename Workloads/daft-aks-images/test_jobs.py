"""Local Parquet integration checks. Worker mount receipts are simulated."""

import json
import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory

from jobs import compare, prepare
from smoke import process


class PartitionTest(unittest.TestCase):
    def test_compare(self):
        with TemporaryDirectory() as directory, chdir(directory):
            root = Path("daft-test")
            prepare(root)
            with self.assertRaises(FileExistsError):
                prepare(root)
            with chdir(root / "images"):
                manifest = json.loads(Path("manifest.json").read_text())
                for rank in range(2):
                    names = sorted(manifest)[rank::2]
                    part = Path("..") / f"part-{rank}"
                    process(names, str(part / "rows"))
                    receipt = {"node": f"node-{rank}", "rank": rank, "ids": names,
                               "input_checks": 13, "write_probe": "EROFS", "filesystem": "nfs4"}
                    (part / "receipt.json").write_text(json.dumps(receipt))
            compare(root)
            file = root / "part-1" / "receipt.json"
            receipt = json.loads(file.read_text())
            receipt["node"] = "node-0"
            file.write_text(json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, "one node"):
                compare(root)
            receipt["ids"].append(receipt["ids"][0])
            file.write_text(json.dumps(receipt))
            with self.assertRaisesRegex(ValueError, "partition"):
                compare(root)
