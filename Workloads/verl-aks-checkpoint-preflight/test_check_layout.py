"""Exercise the layout checker without loading tensors or accessing Azure."""
import tempfile
import unittest
from pathlib import Path

from check_layout import check_layout


class CheckpointLayout(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tracker = self.root / "latest_checkpointed_iteration.txt"
        self.tracker.write_text("10\n")
        self.step = self.root / "global_step_10"
        self.actor = self.step / "actor"
        self.actor.mkdir(parents=True)
        (self.actor / "fsdp_config.json").write_text('{"world_size": 2}')
        (self.step / "data.pt").write_bytes(b"cursor")
        partial = self.root / "global_step_20" / "actor"
        partial.mkdir(parents=True)
        for rank in range(2):
            for kind in ("model", "optim", "extra_state"):
                name = f"{kind}_world_size_2_rank_{rank}.pt"
                (self.actor / name).write_bytes(b"placeholder")
                if kind == "model":
                    (partial / name).write_bytes(b"placeholder")

    def test_newer_folder_does_not_override_tracker(self):
        self.assertEqual(check_layout(self.root, 10, 2), self.step)
        self.tracker.write_text("20")
        with self.assertRaisesRegex(ValueError, "Expected tracker"):
            check_layout(self.root, 10, 2)

    def test_missing_optimizer(self):
        (self.actor / "optim_world_size_2_rank_1.pt").unlink()
        with self.assertRaisesRegex(ValueError, "Missing.*optim"):
            check_layout(self.root, 10, 2)

    def test_empty_cursor(self):
        (self.step / "data.pt").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "data.pt"):
            check_layout(self.root, 10, 2)

    def test_wrong_rank_count(self):
        with self.assertRaisesRegex(ValueError, "world_size"):
            check_layout(self.root, 10, 4)
