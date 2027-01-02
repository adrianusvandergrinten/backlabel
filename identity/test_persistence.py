#!/usr/bin/env python3
import tempfile
import unittest
from pathlib import Path
from persistence import Store


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(directory.cleanup)
        self.store = Store(directory.name)

    def test_guarded_update(self):
        with self.store.transaction():
            with self.store.guarded_update("execution"):
                self.store.write("record", {"value": 1})
            self.store.require_clean()

    def test_interrupted_update(self):
        with self.store.transaction():
            with self.assertRaises(RuntimeError):
                with self.store.guarded_update("execution"):
                    self.store.write("record", {"value": 1})
                    raise RuntimeError("synthetic interruption")
        with Store(self.store.root).transaction() as other:
            with self.assertRaisesRegex(ValueError, "interrupted_update"):
                other.require_clean()
            with self.assertRaisesRegex(ValueError, "interrupted_update"):
                with other.guarded_update("other"):
                    pass

    def test_roundtrip(self):
        with self.store.transaction():
            self.assertIsNone(self.store.read("record"))
            self.store.write("record", {"value": 1})
        with Store(self.store.root).transaction() as other:
            self.assertEqual(other.read("record"), {"value": 1})

    def test_lock_required(self):
        with self.assertRaisesRegex(ValueError, "transaction_required"):
            self.store.read("record")

    def test_replay(self):
        with self.store.transaction():
            self.store.consume("authorization", "id", "execution")
        with Store(self.store.root).transaction() as other:
            with self.assertRaisesRegex(ValueError, "already_consumed"):
                other.consume("authorization", "id", "different")

    def test_traversal(self):
        with self.store.transaction():
            with self.assertRaisesRegex(ValueError, "invalid_record_name"):
                self.store.read("../record")

    def test_symlink(self):
        with self.store.transaction():
            self.store.write("record", {"value": 1})
            (self.store.root / "link.json").symlink_to(self.store.root / "record.json")
            with self.assertRaises(OSError):
                self.store.read("link")

    def test_invalid_write_preserves_record(self):
        with self.store.transaction():
            self.store.write("record", {"value": 1})
            with self.assertRaises(ValueError):
                self.store.write("record", {"value": float("nan")})
            self.assertEqual(self.store.read("record"), {"value": 1})


if __name__ == "__main__":
    unittest.main(verbosity=2)
