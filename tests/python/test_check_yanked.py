"""Run the yanked-crate check against a small index on disk."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/check_yanked.py"
SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


class CheckYanked(unittest.TestCase):
    def check(self, *crates):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path, name in (("se/rd/serde", "serde"), ("3/l/log", "log")):
                (root / path).parent.mkdir(parents=True)
                (root / path).write_text("".join(
                    json.dumps({"name": name, "vers": v, "yanked": y}) + "\n" for v, y in (("1.0.0", True), ("1.0.1", False))))
            (root / "Cargo.lock").write_text('[[package]]\nname = "local"\nversion = "0.1.0"\n' + "".join(
                f'[[package]]\nname = "{n}"\nversion = "{v}"\nsource = "{SOURCE}"\n' for n, v in crates))
            return subprocess.run([sys.executable, "-I", SCRIPT, root / "Cargo.lock", "--index", root.as_uri()],
                                  capture_output=True, text=True)

    def test_good_versions_pass(self):
        result = self.check(("serde", "1.0.1"), ("log", "1.0.1"))
        self.assertEqual((result.returncode, result.stdout), (0, "2 crates checked, none yanked\n"), result.stderr)

    def test_yanked_version_fails(self):
        result = self.check(("serde", "1.0.0"), ("log", "1.0.1"))
        self.assertEqual((result.returncode, result.stderr), (1, "serde 1.0.0 is yanked\n"))

    def test_unknown_version_and_missing_crate_fail(self):
        for crate in (("serde", "9.9.9"), ("absent", "1.0.0")):
            result = self.check(crate)
            self.assertEqual(result.returncode, 1)
            self.assertIn("could not be checked", result.stderr)

    def test_an_oversized_index_entry_is_refused(self):
        spec = importlib.util.spec_from_file_location("check_yanked", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.MAX_INDEX_BYTES = 8
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "3/l").mkdir(parents=True)
            (Path(directory) / "3/l/log").write_text('{"vers": "1.0.1", "yanked": false}\n')
            with self.assertRaisesRegex(ValueError, "larger than 8 bytes"):
                module.yanked(Path(directory).as_uri(), "log", "1.0.1")

    def test_empty_lockfile_fails(self):
        self.assertEqual(self.check().returncode, 1)


if __name__ == "__main__":
    unittest.main()
