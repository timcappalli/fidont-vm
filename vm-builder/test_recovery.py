import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pi-runner/scripts"))
import deploy_state as state


class Recovery(unittest.TestCase):
    def stage(self, plan, backup, content):
        folder = backup / "executables"
        folder.mkdir()
        plan["executables"] = {}
        for name in state.BIN:
            path = folder / name
            path.write_bytes(content)
            plan["executables"]["usr/local/bin/" + name] = state.digest(path)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backup = self.root / "backup"
        self.store = self.root / state.STORE
        self.binary = self.root / "usr/local/bin/fidont-pi"
        for name in state.FILES:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        plan = state.snapshot(self.root, self.backup, "old", "new")
        self.stage(plan, self.backup, b"new")
        candidate = self.backup / "candidate.bin"
        candidate.write_bytes(b"migrated")
        plan["migration"] = state.digest(candidate)
        (self.backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, self.backup, False)
        self.assertEqual(self.binary.read_bytes(), b"new")
        self.assertEqual(self.store.read_bytes(), b"migrated")

    def test_interrupted_upgrade(self):
        for _ in range(2):
            state.apply(self.root, self.backup, True)
            for name in state.FILES:
                self.assertEqual((self.root / name).read_bytes(), name.encode())

    def test_missing_config(self):
        config = self.root / "etc/default/fidont-pi"
        config.unlink()
        backup = self.root / "second"
        plan = state.snapshot(self.root, backup, "old", "new")
        self.stage(plan, backup, b"replacement")
        (backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, backup, False)
        self.binary.write_bytes(b"replacement")
        state.apply(self.root, backup, True)
        self.assertFalse(config.exists())
        self.assertEqual(self.binary.read_bytes(), b"new")

    def test_first_boot(self):
        scp = self.root / state.SCP
        self.store.unlink()
        scp.unlink()
        backup = self.root / "fresh"
        plan = state.snapshot(self.root, backup, "old", "new")
        self.stage(plan, backup, b"upgrade")
        for key, name in (("migration", "candidate.bin"), ("initial_scp", "candidate.scp")):
            (backup / name).write_bytes(name.encode())
            plan[key] = state.digest(backup / name)
        (backup / "plan.json").write_text(json.dumps(plan))
        state.apply(self.root, backup, False)
        self.assertEqual(scp.read_bytes(), b"candidate.scp")
        for name in ("candidate.scp", "candidate.bin"):
            staged = backup / name
            for damage in (None, b"corrupt"):
                if damage is None:
                    staged.unlink()
                else:
                    staged.write_bytes(damage)
                with self.assertRaisesRegex(ValueError, "Cannot remove"):
                    state.apply(self.root, backup, True)
                self.assertEqual(scp.read_bytes(), b"candidate.scp")
                self.assertEqual(self.store.read_bytes(), b"candidate.bin")
                staged.write_bytes(name.encode())
        scp.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            state.apply(self.root, backup, True)
        self.assertEqual(scp.read_bytes(), b"changed")
        scp.write_bytes(b"candidate.scp")
        state.apply(self.root, backup, True)
        self.assertFalse(scp.exists() or self.store.exists())
        self.assertTrue((backup / "candidate.scp").exists())

    def test_later_binary_survives(self):
        self.binary.write_bytes(b"later")
        with self.assertRaisesRegex(ValueError, "changed independently"):
            state.apply(self.root, self.backup, True)
        self.assertEqual(self.binary.read_bytes(), b"later")
        self.assertEqual(self.store.read_bytes(), b"migrated")

    def test_new_state_survives(self):
        self.store.write_bytes(b"new state")
        with self.assertRaises(ValueError):
            state.apply(self.root, self.backup, True)
        self.assertEqual(self.store.read_bytes(), b"new state")
        self.assertEqual(self.binary.read_bytes(), b"new")

    def test_corrupt_snapshot(self):
        (self.backup / state.STORE).write_bytes(b"bad")
        with self.assertRaises(ValueError):
            state.apply(self.root, self.backup, True)
        self.assertEqual(self.store.read_bytes(), b"migrated")


if __name__ == "__main__":
    unittest.main()
