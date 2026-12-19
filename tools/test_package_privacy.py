"""Distinguish the compiler's neutral remap root from a physical home path."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("signal_package", Path(__file__).with_name("package.py"))
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PrivacyTest(unittest.TestCase):
    def test_neutral_build_root(self):
        package.check_private(b"/__build/home/.cache/zig/module")

    def test_physical_home_path_rejected(self):
        for path in (b"/Users/example/private.rs", b"/home/example/private.rs"):
            with self.assertRaises((ValueError, SystemExit)):
                package.check_private(path)

    def test_actual_login_rejected(self):
        if len(Path.home().name) >= 5:
            with self.assertRaises((ValueError, SystemExit)):
                package.check_private(Path.home().name.encode())


if __name__ == "__main__":
    unittest.main()
