from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
doctor = runpy.run_path(str(REPO / "tools/duress"))


class Doctor(unittest.TestCase):
    def test_version_boundaries(self):
        check = doctor["version_ok"]
        self.assertTrue(check("rustc 1.89.0 (build)", "rustc", (1, 89)))
        self.assertFalse(check("Dart SDK version: 3.9.9", "Dart SDK version:", (3, 10)))
        self.assertFalse(check("", "cargo", (1, 89)))
        self.assertTrue(check("javac 21", "javac", (21, 0)))

    def stub_tools(self, **outputs):
        """A PATH with only these programs; each prints its bytes and succeeds."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name, output in outputs.items():
            tool = Path(folder.name, name)
            Path(folder.name, name + ".txt").write_bytes(output)
            tool.write_text(f'#!/bin/sh\n/bin/cat "{tool}.txt"\n')
            tool.chmod(0o755)
        return patch.dict(os.environ, {"PATH": folder.name}, clear=True)

    def test_tool_output_that_is_not_utf8(self):
        with self.stub_tools(rustc=b"rustc 1.98.0 (caf\xe9)\n", git=b"git \xff\n"):
            checks = dict(doctor["checks"](set()))
        self.assertTrue(checks["Rust >= 1.89"])
        self.assertTrue(checks["Git"])

    def test_android_needs_a_rust_that_can_lock_files(self):
        label = "Rust >= 1.98 (Android)"
        for version, ok in (("1.89.0", False), ("1.97.1", False), ("1.98.0", True), ("1.100.1", True)):
            with self.subTest(version=version), self.stub_tools(rustc=f"rustc {version} (build)\n".encode()):
                self.assertIs(dict(doctor["checks"]({"android", "ios"}))[label], ok)
                for platforms in (set(), {"ios"}, {"dart"}):
                    checks = dict(doctor["checks"](platforms))
                    self.assertTrue(checks["Rust >= 1.89"])
                    self.assertNotIn(label, checks)
        self.assertIn("cannot lock files on Android", doctor["remedy"](label))

    def test_cargo_ndk_version(self):
        for output, ok in (("cargo-ndk 4.1.2", True), ("cargo-ndk 4.0.0", False), ("cargo-ndk 3.5.4", False)):
            with self.subTest(output=output), self.stub_tools(cargo=output.encode()):
                self.assertIs(dict(doctor["checks"]({"android"}))["cargo-ndk >= 4.1"], ok)

    def test_targets_are_those_of_the_active_compiler(self):
        # rustup can list a target of its default toolchain that the rustc on PATH does not have, and rustc prints a
        # directory whether or not the target is installed.
        label = "Rust target aarch64-linux-android"
        with tempfile.TemporaryDirectory() as d:
            for lib, files, ok in (("missing", None, False), ("empty", [], False), ("full", ["libstd-1a2b.rlib"], True)):
                path = Path(d, lib)
                if files is not None:
                    path.mkdir()
                    for f in files:
                        (path / f).touch()
                with self.subTest(lib=lib), self.stub_tools(rustc=f"{path}\n".encode(),
                                                            rustup=b"aarch64-linux-android\n"):
                    self.assertIs(dict(doctor["checks"]({"android"}))[label], ok)

    def test_version_ignores_numbers_in_diagnostics(self):
        check = doctor["version_ok"]
        warning = "Picked up JAVA_TOOL_OPTIONS: -XX:MaxRAMPercentage=75.0\n"
        self.assertFalse(check(warning + "javac 17.0.10", "javac", (21, 0)))
        self.assertFalse(check(warning, "javac", (21, 0)))
        self.assertTrue(check("warning: 1 issue\ncargo 1.89.0", "cargo", (1, 89)))
        self.assertTrue(check("Dart SDK version: 3.10.1 (stable)", "Dart SDK version:", (3, 10)))

    def cli(self, *args):
        out = io.StringIO()
        with patch("sys.argv", ["duress", "doctor", *args]), redirect_stdout(out):
            code = doctor["main"]()
        return code, out.getvalue()

    def test_all_missing_tools_have_hints(self):
        with patch.dict(doctor["main"].__globals__, probe=lambda *_: "", ANDROID_SDK_FALLBACK="/nonexistent"), \
                patch.dict(os.environ, {}, clear=True):
            code, out = self.cli("--platform", "all", "--json")
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertFalse(report["ok"])
            failed = {r["name"]: r["hint"] for r in report["checks"] if not r["ok"]}
            self.assertTrue(all(failed.values()))
            self.assertIn("Dart >= 3.10", failed)
            self.assertIn("Xcode", failed)
            self.assertIn("Android NDK", failed)
            self.assertIn("rustup target add aarch64-apple-ios", failed["Rust target aarch64-apple-ios"])
            code, out = self.cli("--platform", "android")
            self.assertEqual(code, 1)
            self.assertIn(failed["Android NDK"], out)

    def test_json_success(self):
        with patch.dict(doctor["main"].__globals__, checks=lambda _: [("Git", True)]):
            code, out = self.cli("--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"ok": True, "checks": [{"name": "Git", "ok": True, "hint": None}]})

    def test_core_does_not_depend_on_mobile_tools(self):
        checks = doctor["checks"]

        def probe(tool, *_):
            return f"{tool} 1.100.1" if tool in ("cargo", "rustc", "git") else ""

        with patch.dict(checks.__globals__, probe=probe, ANDROID_SDK_FALLBACK="/nonexistent"):
            self.assertTrue(all(ok for _, ok in checks(set())))
            with patch.dict(os.environ, {}, clear=True):
                result = dict(checks({"android", "dart", "ios"}))
                for label in ("Android NDK", "Xcode", "Dart >= 3.10", "Rust target aarch64-apple-ios"):
                    self.assertFalse(result[label])


def sdk_with_ndks(root, *versions, empty=()):
    for version in versions:
        (root / "ndk" / version).mkdir(parents=True)
        (root / "ndk" / version / "source.properties").write_text("Pkg.Revision = " + version)
    for version in empty:
        (root / "ndk" / version).mkdir(parents=True)
    return str(root)


class AndroidPaths(unittest.TestCase):
    """The doctor and scripts/build-android.sh choose the same SDK and NDK (one resolver in tools/duress)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        patcher = patch.dict(doctor["android_paths"].__globals__, ANDROID_SDK_FALLBACK=str(self.root / "brew"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_sdk_root_alone_is_used(self):
        sdk = sdk_with_ndks(self.root / "sdk", "27.0.1")
        self.assertEqual(doctor["android_paths"]({"ANDROID_SDK_ROOT": sdk}), (sdk, f"{sdk}/ndk/27.0.1"))

    def test_android_home_wins_and_fallback_is_last(self):
        home = sdk_with_ndks(self.root / "home", "27.0.1")
        other = sdk_with_ndks(self.root / "other", "28.0.1")
        self.assertEqual(doctor["android_paths"]({"ANDROID_HOME": home, "ANDROID_SDK_ROOT": other})[0], home)
        self.assertEqual(doctor["android_paths"]({}), (str(self.root / "brew"), None))

    def test_newest_complete_ndk_by_version(self):
        sdk = sdk_with_ndks(self.root / "sdk", "9.0.1", "30.0.14904198", "27.3.1", empty=("31.0.1",))
        self.assertEqual(doctor["android_paths"]({"ANDROID_HOME": sdk})[1], f"{sdk}/ndk/30.0.14904198")

    def test_ndk_home_must_be_an_ndk(self):
        sdk = sdk_with_ndks(self.root / "sdk", "27.0.1")
        self.assertIsNone(doctor["android_paths"]({"ANDROID_HOME": sdk, "ANDROID_NDK_HOME": sdk})[1])
        ndk = f"{sdk}/ndk/27.0.1"
        self.assertEqual(doctor["android_paths"]({"ANDROID_HOME": sdk, "ANDROID_NDK_HOME": ndk})[1], ndk)

    def export(self, env):
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.argv", ["duress", "android-paths", "--export"]), patch.dict(os.environ, env, clear=True), \
                redirect_stdout(out), redirect_stderr(err):
            code = doctor["main"]()
        return code, out.getvalue(), err.getvalue()

    def test_export_lines_set_the_resolved_paths(self):
        sdk = sdk_with_ndks(self.root / "my sdk", "27.0.1")
        code, out, _ = self.export({"ANDROID_SDK_ROOT": sdk})
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(),
                         [f"export ANDROID_HOME='{sdk}'", f"export ANDROID_NDK_HOME='{sdk}/ndk/27.0.1'"])

    def test_export_without_ndk_sets_only_the_sdk(self):
        (self.root / "sdk").mkdir()
        sdk = str(self.root / "sdk")
        code, out, err = self.export({"ANDROID_HOME": sdk})
        self.assertEqual((code, out), (0, f"export ANDROID_HOME={sdk}\n"))
        self.assertIn("No Android NDK found", err)

    def test_export_refuses_a_missing_sdk(self):
        code, out, err = self.export({})
        self.assertEqual((code, out), (1, ""))
        self.assertIn("No Android SDK found", err)

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_export_lines_work_in_a_shell(self):
        sdk = sdk_with_ndks(self.root / "it's here", "27.0.1")
        tool = REPO / "tools/duress"
        script = f'eval "$(python3 -I {tool} android-paths --export)" && echo "$ANDROID_HOME|$ANDROID_NDK_HOME"'
        p = subprocess.run(["bash", "-c", script], env={"PATH": os.environ["PATH"], "ANDROID_SDK_ROOT": sdk},
                           capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, f"{sdk}|{sdk}/ndk/27.0.1"))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_build_script_uses_the_checked_paths(self):
        # A stub cargo records the environment at the first call and stops before anything is built.
        sdk = sdk_with_ndks(self.root / "sdk", "30.0.1", empty=("31.0.1",))
        stub = self.root / "bin"
        stub.mkdir()
        record = self.root / "env"
        (stub / "cargo").write_text(f'#!/bin/sh\necho "$ANDROID_HOME|$ANDROID_NDK_HOME" > "{record}"\nexit 3\n')
        (stub / "cargo").chmod(0o755)
        env = {"PATH": f"{stub}:{os.environ['PATH']}", "ANDROID_SDK_ROOT": sdk}
        p = subprocess.run(["bash", str(REPO / "scripts/build-android.sh")], env=env, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(record.read_text().strip(), f"{sdk}|{sdk}/ndk/30.0.1")

        # Without an NDK the script stops with the doctor's hint instead of building with an empty path.
        env["ANDROID_SDK_ROOT"] = str(self.root / "none")
        record.unlink()
        p = subprocess.run(["bash", str(REPO / "scripts/build-android.sh")], env=env, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("No Android NDK found", p.stderr)
        self.assertFalse(record.exists())

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_build_script_checks_the_rust_version(self):
        # Without an SDK the script stops right after the version check, before anything is built.
        stub = self.root / "bin"
        stub.mkdir()
        env = {"PATH": f"{stub}:{os.environ['PATH']}", "ANDROID_SDK_ROOT": str(self.root / "none")}
        for version, refused in (("1.97.1", True), ("1.98.0", False), ("1.100.1", False), ("2.0.0", False),
                                 ("1.99.0-nightly", False)):
            with self.subTest(version):
                (stub / "rustc").write_text(f'#!/bin/sh\necho "rustc {version} (0123456789 2027-01-01)"\n')
                (stub / "rustc").chmod(0o755)
                p = subprocess.run(["bash", str(REPO / "scripts/build-android.sh")], env=env, capture_output=True, text=True)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual("Android needs Rust 1.98" in p.stderr, refused, p.stderr)


if __name__ == "__main__":
    unittest.main()
