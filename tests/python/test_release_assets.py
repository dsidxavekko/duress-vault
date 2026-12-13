"""Exercise the actual packager with tiny stand-ins for platform build outputs."""

import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0-test"


def stage(directory):
    def put(name):
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fixture")

    put("android/duress-release.aar")
    jar = io.BytesIO()
    with ZipFile(jar, "w") as classes:
        classes.writestr("uniffi/duress_ffi/Vault.class", b"class")
    with ZipFile(directory / "android/duress-release.aar", "w") as aar:
        aar.writestr("classes.jar", jar.getvalue())
        aar.writestr("AndroidManifest.xml", b"manifest")
        aar.writestr("proguard.txt", b"rules")
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"):
            aar.writestr(f"jni/{abi}/libduress_ffi.so", b"native")
            put(f"dart/native/android/{abi}/libduress_ffi.so")
    for name in ("Package.swift", "Sources/Duress/duress_ffi.swift", "Tests/DuressTests/DuressTests.swift",
                 "Tests/DuressTests/IntegrationExample.swift", "DuressFFI.xcframework/Info.plist"):
        put("ios/" + name)
    for arch in ("ios-arm64", "ios-arm64_x86_64-simulator"):
        for member in ("libduress_ffi.a", "Headers/module.modulemap", "Headers/duress_ffiFFI.h"):
            put(f"ios/DuressFFI.xcframework/{arch}/{member}")
    for name in ("lib/src/duress_ffi.dart", "lib/src/uniffi_runtime.dart", "native/libduress_ffi.so",
                 "native/libduress_ffi.dylib"):
        put("dart/" + name)
    for sdk in ("iphoneos", "iphonesimulator/arm64", "iphonesimulator/x86_64"):
        put(f"dart/native/ios/{sdk}/libduress_ffi.dylib")


class ReleaseAssets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        stage(cls.root / "stage")
        subprocess.run(["bash", ROOT / "scripts/package-release.sh", VERSION, cls.root / "stage", cls.root / "dist"],
                       check=True, stdout=subprocess.DEVNULL)

    def setUp(self):
        self.dist = self.root / self.id()
        shutil.copytree(self.root / "dist", self.dist)

    def verify(self, message):
        result = subprocess.run([sys.executable, "-I", ROOT / "scripts/verify_release.py", VERSION, self.dist],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn(message, result.stderr)

    def rewrite(self, pattern, suffix, replacement=None):
        path = next(self.dist.glob(pattern))
        with ZipFile(path) as archive:
            members = {n: archive.read(n) for n in archive.namelist()}
        key = next(n for n in members if n.endswith(suffix))
        if replacement is None:
            del members[key]
        else:
            members[key] = replacement
        with ZipFile(path, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        # Recompute the outer manifest so the test reaches the inner checks.
        (self.dist / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in self.dist.iterdir() if p.name != "SHA256SUMS"))

    def test_outer_digest(self):
        next(self.dist.glob("*.aar")).write_bytes(b"changed")
        self.verify("SHA256SUMS mismatch")

    def test_size_comparison_includes_native_libraries(self):
        command = [sys.executable, "-I", ROOT / "scripts/release_sizes.py", self.dist]
        sizes = json.loads(subprocess.check_output(command))
        self.assertEqual(sizes["android/jni/x86_64/libduress_ffi.so"], len(b"native"))
        self.assertEqual(sizes["dart/native/libduress_ffi.so"], len(b"fixture"))
        self.assertGreater(sizes["ios/XCFramework"], 0)
        sizes["ios.zip"] = sizes["ios.zip"] * 10 // 11 + 1
        sizes["dart.zip"] //= 2
        sizes["android.aar"] *= 2
        baseline = self.root / "previous.json"
        baseline.write_text(json.dumps(sizes))
        report = subprocess.check_output([*command, "--baseline", baseline], text=True)
        self.assertIn("-50.00%", report)
        self.assertEqual(report.splitlines()[-1], "> **Warning** Growth above 10% for `dart.zip`")

    def test_wrong_dart_version(self):
        self.rewrite("*dart*.zip", "/pubspec.yaml", b"version: 0.1.0")
        self.verify(f"expected {VERSION}")

    def test_missing_asset(self):
        next(self.dist.glob("*.aar")).unlink()
        self.verify(f"missing=['duress-android-{VERSION}.aar']")

    def test_missing_abi(self):
        self.rewrite("*.aar", "x86_64/libduress_ffi.so")
        self.verify("x86_64/libduress_ffi.so")

    def test_empty_simulator_library(self):
        self.rewrite("*ios*.zip", "simulator/libduress_ffi.a", b"")
        self.verify("empty member")

    def test_dart_digest(self):
        self.rewrite("*dart*.zip", "native/libduress_ffi.so", b"changed")
        self.verify("SHA256SUMS mismatch")

    def test_extra_asset(self):
        (self.dist / "old.zip").touch()
        self.verify("unexpected=['old.zip']")

    def test_repack_drops_old_members(self):
        path = next(self.dist.glob("*ios*.zip"))
        stale = f"duress-ios-{VERSION}/obsolete.swift"
        with ZipFile(path, "a") as archive:
            archive.writestr(stale, b"old")
        subprocess.run(["bash", ROOT / "scripts/package-release.sh", VERSION, self.root / "stage", self.dist],
                       check=True, stdout=subprocess.DEVNULL)
        with ZipFile(path) as archive:
            self.assertNotIn(stale, archive.namelist())


if __name__ == "__main__":
    unittest.main()
