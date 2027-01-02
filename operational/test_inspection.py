#!/usr/bin/env python3
"""Nonprivileged tests; never dispatch a live inspection."""
import unittest
from unittest.mock import patch
from pathlib import Path
from inspection import fixed_command, protected_script, dispatch_internal


class InspectionTests(unittest.TestCase):
    def test_fixed_command(self):
        self.assertEqual(fixed_command("system.01", "inspect"),
                         ["/usr/bin/bash", "--noprofile", "--norc", "-s"])

    def test_other_procedure(self):
        with self.assertRaisesRegex(ValueError, "operation_not_allowed"):
            fixed_command("system.02", "inspect")

    def test_other_operation(self):
        with self.assertRaisesRegex(ValueError, "operation_not_allowed"):
            fixed_command("system.01", "bash")

    def test_relative_path(self):
        with self.assertRaisesRegex(ValueError, "absolute_path_required"):
            protected_script(Path("inspect.sh"), "0" * 64)

    def test_unprivileged_dispatch(self):
        with patch("inspection.os.geteuid", return_value=1000):
            with self.assertRaisesRegex(ValueError, "privileged_broker_required"):
                dispatch_internal("system.01", "inspect", "0" * 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
