import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

doctor = runpy.run_path(str(Path(__file__).resolve().parents[2] / "tools/duress"))


class Doctor(unittest.TestCase):
    def test_version_boundaries(self):
        check = doctor["version_ok"]
        self.assertTrue(check("rustc 1.89.0 (build)", "rustc", (1, 89)))
        self.assertFalse(check("Dart SDK version: 3.9.9", "Dart SDK version:", (3, 10)))
        self.assertFalse(check("", "cargo", (1, 89)))
        self.assertTrue(check("javac 21", "javac", (21, 0)))

    def test_version_ignores_numbers_in_diagnostics(self):
        check = doctor["version_ok"]
        warning = "Picked up JAVA_TOOL_OPTIONS: -XX:MaxRAMPercentage=75.0\n"
        self.assertFalse(check(warning + "javac 17.0.10", "javac", (21, 0)))
        self.assertFalse(check(warning, "javac", (21, 0)))
        self.assertTrue(check("warning: 1 issue\ncargo 1.89.0", "cargo", (1, 89)))
        self.assertTrue(check("Dart SDK version: 3.10.1 (stable)", "Dart SDK version:", (3, 10)))

    def test_core_does_not_depend_on_mobile_tools(self):
        checks = doctor["checks"]
        def probe(tool, *_):
            return f"{tool} 1.100.1" if tool in ("cargo", "rustc", "git") else ""

        with patch.dict(checks.__globals__, probe=probe):
            self.assertTrue(all(ok for _, ok in checks(set())))
            with patch.dict(os.environ, {}, clear=True):
                result = dict(checks({"android", "dart", "ios"}))
                for label in ("Android NDK", "Xcode", "Dart >= 3.10", "Rust target aarch64-apple-ios"):
                    self.assertFalse(result[label])


if __name__ == "__main__":
    unittest.main()
