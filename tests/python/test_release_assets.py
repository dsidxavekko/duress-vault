"""Exercise the actual packager with tiny stand-ins for platform build outputs."""

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0-test"

API = "ffi_duress_ffi_uniffi_contract_version"
ELF = {"arm64-v8a": (64, 183), "armeabi-v7a": (32, 40), "x86_64": (64, 62)}
CPUS = {"arm64": 0x0100000C, "x86_64": 0x01000007}
MACOS, IOS, SIMULATOR = 1, 2, 7


def elf(abi, align=0x4000, names=(API,), text=b""):
    """The smallest shared library with one loadable segment and a dynamic symbol table."""
    bits, machine = ELF[abi]
    wide = bits == 64
    header, program, section, symbol = (64, 56, 64, 24) if wide else (52, 32, 40, 16)
    strings, symbols = b"\0", b"\0" * symbol
    for name in names:
        symbols += (struct.pack("<IBBHQQ", len(strings), 0x12, 0, 1, 0, 0) if wide else
                    struct.pack("<IIIBBH", len(strings), 0, 0, 0x12, 0, 1))
        strings += name.encode() + b"\0"
    strings += text
    at = header + program
    sections = b"\0" * section
    form = "<IIQQQQIIQQ" if wide else "<IIIIIIIIII"
    sections += struct.pack(form, 0, 3, 0, 0, at, len(strings), 0, 0, 1, 0)
    sections += struct.pack(form, 0, 11, 0, 0, at + len(strings), len(symbols), 1, 0, 8, symbol)
    data = b"\x7fELF" + bytes([bits // 32, 1, 1]) + b"\0" * 9
    data += struct.pack("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", 3, machine, 1, 0, header,
                        at + len(strings) + len(symbols), 0, header, program, 1, section, 3, 0)
    data += (struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0, 0, align) if wide else
             struct.pack("<IIIIIIII", 1, 0, 0, 0, 0, 0, 5, align))
    return data + strings + symbols + sections


def macho(cpu, platform, names=(API,)):
    strings, symbols, at = b"\0", b"", 32 + 72 + 24 + 24
    for name in names:
        symbols += struct.pack("<IBBHQ", len(strings), 0x0F, 1, 0, 0)
        strings += b"_" + name.encode() + b"\0"
    size = at + len(symbols) + len(strings)
    return (struct.pack("<IIIIIIII", 0xFEEDFACF, CPUS[cpu], 0, 6, 3, 120, 0, 0) +
            struct.pack("<II16sQQQQIIII", 0x19, 72, b"__LINKEDIT", 0, size, 0, size, 1, 1, 0, 0) +
            struct.pack("<IIIIII", 0x32, 24, platform, 0, 0, 0) +
            struct.pack("<IIIIII", 0x2, 24, at, len(names), at + len(symbols), len(strings)) + symbols + strings)


def member(name, body):
    body += b"\n" * (len(body) % 2)
    name = name.encode().ljust(16, b"\0")
    return b"#1/16".ljust(16) + b"0".ljust(32) + str(len(body) + 16).encode().ljust(10) + b"`\n" + name + body


def static(cpu, platform, extra=b"", **options):
    return b"!<arch>\n" + member("__.SYMDEF", b"index") + member("lib.o", macho(cpu, platform, **options)) + extra


def fat(*parts):
    at, header, body = 8 + 20 * len(parts), struct.pack(">II", 0xCAFEBABE, len(parts)), b""
    for part in parts:
        header += struct.pack(">IIIII", 0, 0, at + len(body), len(part), 0)
        body += part
    return header + body


def stage(directory):
    def put(name, data=b"fixture"):
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    put("android/duress-release.aar")
    jar = io.BytesIO()
    with ZipFile(jar, "w") as classes:
        classes.writestr("uniffi/duress_ffi/Vault.class", b"class")
    with ZipFile(directory / "android/duress-release.aar", "w") as aar:
        aar.writestr("classes.jar", jar.getvalue())
        aar.writestr("AndroidManifest.xml", b"manifest")
        aar.writestr("proguard.txt", b"rules")
        for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"):
            aar.writestr(f"jni/{abi}/libduress_ffi.so", elf(abi))
            put(f"dart/native/android/{abi}/libduress_ffi.so", elf(abi))
    for name in ("Package.swift", "Sources/Duress/duress_ffi.swift", "Sources/Duress/PrivacyInfo.xcprivacy",
                 "Tests/DuressTests/DuressTests.swift", "Tests/DuressTests/IntegrationExample.swift",
                 "Tests/DuressTests/MigrationExample.swift", "DuressFFI.xcframework/Info.plist"):
        put("ios/" + name)
    for arch, library in (("ios-arm64", static("arm64", IOS)),
                          ("ios-arm64_x86_64-simulator", fat(static("arm64", SIMULATOR), static("x86_64", SIMULATOR)))):
        put(f"ios/DuressFFI.xcframework/{arch}/libduress_ffi.a", library)
        for member in ("Headers/module.modulemap", "Headers/duress_ffiFFI.h"):
            put(f"ios/DuressFFI.xcframework/{arch}/{member}")
    for name in ("lib/src/duress_ffi.dart", "lib/src/uniffi_runtime.dart"):
        put("dart/" + name)
    put("dart/native/libduress_ffi.so", elf("x86_64", align=0x1000))
    put("dart/native/libduress_ffi.dylib", macho("arm64", MACOS))
    for sdk, cpu, platform in (("iphoneos", "arm64", IOS), ("iphonesimulator/arm64", "arm64", SIMULATOR),
                               ("iphonesimulator/x86_64", "x86_64", SIMULATOR)):
        put(f"dart/native/ios/{sdk}/libduress_ffi.dylib", macho(cpu, platform))
    # Left by Finder in a working copy; the packager must drop them.
    put("ios/Sources/.DS_Store")
    put("dart/lib/.DS_Store")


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

    def rewrite(self, pattern, suffix, replacement=None, inner_sums=False):
        path = next(self.dist.glob(pattern))
        with ZipFile(path) as archive:
            members = {n: archive.read(n) for n in archive.namelist()}
        key = next(n for n in members if n.endswith(suffix))
        if replacement is None:
            del members[key]
        else:
            members[key] = replacement
            sums = f"{path.stem}/native/SHA256SUMS"
            if inner_sums and sums in members:
                root = f"{path.stem}/native/"
                members[sums] = "".join(f"{hashlib.sha256(members[root + line[66:]]).hexdigest()}  {line[66:]}\n"
                                        for line in members[sums].decode().splitlines()).encode()
        with ZipFile(path, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        # Recompute the outer manifest so the test reaches the inner checks.
        self.sum_assets()

    def add(self, pattern, name, data=b"extra"):
        """Adds a member to an archive, or to classes.jar inside the AAR, and keeps every checksum valid."""
        path = next(self.dist.glob(pattern))
        with ZipFile(path, "a") as archive:
            archive.writestr(name if path.suffix == ".aar" else f"{path.stem}/{name}", data)
        self.sum_assets()

    def sum_assets(self):
        (self.dist / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
            for p in self.dist.iterdir() if p.name != "SHA256SUMS"))

    def fresh(self):
        shutil.rmtree(self.dist)
        shutil.copytree(self.root / "dist", self.dist)

    def test_the_packed_fixtures_pass(self):
        # Directory entries are fine wherever they are.
        self.add("*.aar", "jni/", b"")
        subprocess.run([sys.executable, "-I", ROOT / "scripts/verify_release.py", VERSION, self.dist],
                       check=True, stdout=subprocess.DEVNULL)

    def test_an_unexpected_member_is_refused(self):
        for pattern, name in (
            ("*.aar", "jni/x86_64/libother.so"), ("*.aar", "libs/other.jar"), ("*.aar", "classes.dex"),
            ("*ios*.zip", "Sources/Duress/extra.swift"), ("*ios*.zip", "DuressFFI.xcframework/ios-arm64/other.a"),
            ("*dart*.zip", "lib/extra.dart"), ("*dart*.zip", "hook/link.dart"), ("*dart*.zip", "native/libother.so"),
            ("*dart*.zip", "extra/"),  # a "directory" with contents
        ):
            with self.subTest(name):
                self.fresh()
                self.add(pattern, name)
                self.verify("unexpected archive member " if pattern == "*.aar" else "unexpected archive member duress-")
                self.verify(name)

    def test_an_unexpected_member_of_classes_jar_is_refused(self):
        for name in ("uniffi/duress_ffi/libother.so", "io/duress/classes.dex", "io/duress/Other.java",
                     "io/duress/Other.class", "io/duress/check/Other.class", "uniffi/duress_ffi/Other.class",
                     "uniffi/duress_ffi/VaultOther.class", "uniffi/duress_ffi/sub/Vault.class", "com/example/Other.class", "io/other/Other.class", "Other.class", "META-INF/services/other"):
            with self.subTest(name):
                self.fresh()
                path = next(self.dist.glob("*.aar"))
                with ZipFile(path) as aar:
                    inner = io.BytesIO(aar.read("classes.jar"))
                with ZipFile(inner, "a") as jar:
                    jar.writestr(name, b"extra")
                self.rewrite("*.aar", "classes.jar", inner.getvalue())
                self.verify(f"unexpected archive member classes.jar: {name}")

    def test_the_classes_of_the_library_are_known(self):
        """The public types of the FFI crate and the check package must be in the verifier's lists."""
        spec = importlib.util.spec_from_file_location("verify_release", ROOT / "scripts/verify_release.py")
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        names = {f"uniffi/duress_ffi/{name}" for name in ("Vault$Companion", "FfiConverterTypeVault", "UniffiLib$1")}
        # Kotlin's name for an error ends in Exception.
        names |= {"uniffi/duress_ffi/" + re.sub("Error$", "Exception", name) for source in
                  (ROOT / "crates/duress-ffi/src").rglob("*.rs") for name in
                  re.findall(r"uniffi::(?:Object|Record|Enum|Error)\b[^\n]*\n(?:#\[[^\n]*\n|///[^\n]*\n)*pub (?:struct|enum) (\w+)",
                             source.read_text(encoding="utf-8"))}
        self.assertIn("uniffi/duress_ffi/Session", names)
        for source in (ROOT / "android/duress/src/main/kotlin/io/duress/check").glob("*.kt"):
            text = source.read_text(encoding="utf-8")
            names |= {"io/duress/check/" + name for name in
                      re.findall(r"^(?:(?:public|internal|data|enum|sealed|open|fun) )*(?:class|interface|object) (\w+)", text, re.M)}
            names.add(f"io/duress/check/{source.stem}Kt")
        self.assertGreater(len(names), 18)
        self.assertEqual([n for n in sorted(names) if not verifier.JAR_FILES.fullmatch(n + ".class")], [])

    def test_outer_digest(self):
        next(self.dist.glob("*.aar")).write_bytes(b"changed")
        self.verify("SHA256SUMS mismatch")

    def test_size_comparison_includes_native_libraries(self):
        command = [sys.executable, "-I", ROOT / "scripts/release_sizes.py", self.dist]
        sizes = json.loads(subprocess.check_output(command))
        self.assertEqual(sizes["android/jni/x86_64/libduress_ffi.so"], len(elf("x86_64")))
        self.assertEqual(sizes["dart/native/libduress_ffi.so"], len(elf("x86_64")))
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

    def test_exports_written_by_hand_are_known(self):
        """The packager's check must accept every function that the FFI crate exports besides UniFFI's own."""
        names = [name for source in sorted((ROOT / "crates/duress-ffi/src").rglob("*.rs"))
                 for name in re.findall(r"#\[(?:unsafe\()?no_mangle\)?\]\s+pub (?:unsafe )?extern \"C\" fn (\w+)",
                                        source.read_text(encoding="utf-8"))]
        self.assertIn("duress_ffi_dart_enter", names)
        self.rewrite("*.aar", "x86_64/libduress_ffi.so", elf("x86_64", names=[API, *names]))
        subprocess.run([sys.executable, "-I", ROOT / "scripts/verify_release.py", VERSION, self.dist],
                       check=True, stdout=subprocess.DEVNULL)

    def test_wrong_native_libraries(self):
        """Every one of these has valid checksums."""
        android, ios, dart = "*.aar", "*ios*.zip", "*dart*.zip"
        for name, pattern, suffix, data, message in (
            ("text file", android, "arm64-v8a/libduress_ffi.so", b"library", "not a 64-bit"),
            ("cut off", android, "arm64-v8a/libduress_ffi.so", elf("arm64-v8a")[:90], "damaged library"),
            ("other CPU", android, "arm64-v8a/libduress_ffi.so", elf("x86_64"), "wrong CPU"),
            ("32-bit CPU", android, "armeabi-v7a/libduress_ffi.so", elf("arm64-v8a"), "not a 32-bit"),
            ("4 KB pages", android, "x86_64/libduress_ffi.so", elf("x86_64", align=0x1000), "aligned to 4096"),
            ("not our library", android, "x86_64/libduress_ffi.so", elf("x86_64", names=["other"]), "is not exported"),
            ("extra export", android, "x86_64/libduress_ffi.so", elf("x86_64", names=[API, "test_hook"]), "test_hook"),
            ("unknown Dart export", android, "x86_64/libduress_ffi.so",
             elf("x86_64", names=[API, "duress_ffi_dart_enter_test"]), "duress_ffi_dart_enter_test"),
            ("home folder", android, "x86_64/libduress_ffi.so", elf("x86_64", text=b"/Users/someone/.cargo/a.rs"),
             "path of the build machine"),
            ("appended to Android", android, "arm64-v8a/libduress_ffi.so", elf("arm64-v8a") + b"x",
             "1 bytes appended"),
            ("appended to 32-bit", android, "armeabi-v7a/libduress_ffi.so", elf("armeabi-v7a") + b"\0" * 16,
             "16 bytes appended"),
            ("appended on Linux", dart, "native/libduress_ffi.so", elf("x86_64") + b"x", "1 bytes appended"),
            ("appended to dylib", dart, "iphoneos/libduress_ffi.dylib", macho("arm64", IOS) + b"x",
             "1 bytes appended"),
            ("other CPU in Dart", dart, "android/x86_64/libduress_ffi.so", elf("arm64-v8a"), "wrong CPU"),
            ("other CPU on Linux", dart, "native/libduress_ffi.so", elf("arm64-v8a"), "wrong CPU"),
            ("device for simulator", dart, "simulator/arm64/libduress_ffi.dylib", macho("arm64", IOS), "expected 7"),
            ("macOS for iPhone", dart, "iphoneos/libduress_ffi.dylib", macho("arm64", MACOS), "expected 2"),
            ("one CPU of two", ios, "simulator/libduress_ffi.a", fat(static("arm64", SIMULATOR)), "expected ['arm64', 'x86_64']"),
            ("simulator for iPhone", ios, "ios-arm64/libduress_ffi.a", static("arm64", SIMULATOR), "expected platform 2"),
            ("not our static library", ios, "ios-arm64/libduress_ffi.a", static("arm64", IOS, names=["other"]),
             "is not defined"),
            ("appended to static library", ios, "ios-arm64/libduress_ffi.a", static("arm64", IOS) + b"x",
             "1 bytes appended"),
            ("appended to one CPU", ios, "simulator/libduress_ffi.a",
             fat(static("arm64", SIMULATOR) + b"xy", static("x86_64", SIMULATOR)), "2 bytes appended"),
            ("appended to fat file", ios, "simulator/libduress_ffi.a",
             fat(static("arm64", SIMULATOR), static("x86_64", SIMULATOR)) + b"x", "1 bytes appended"),
            ("extra member", ios, "ios-arm64/libduress_ffi.a", static("arm64", IOS, extra=member("run.sh", b"#!/bin/sh")),
             "members that are not object files: ['run.sh']"),
            ("second symbol table", ios, "ios-arm64/libduress_ffi.a",
             static("arm64", IOS, extra=member("__.SYMDEF", b"index")), "members that are not object files"),
            ("cut off member", ios, "ios-arm64/libduress_ffi.a", static("arm64", IOS)[:-4], "cut off"),
        ):
            with self.subTest(name):
                self.fresh()
                self.rewrite(pattern, suffix, data, inner_sums=True)
                self.verify(message)

    def test_missing_privacy_manifest(self):
        self.rewrite("*ios*.zip", "PrivacyInfo.xcprivacy")
        self.verify("PrivacyInfo.xcprivacy")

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

    def test_a_malformed_version_is_refused(self):
        for version in ("../0.1.0", "0.1", "0.1.0-a/b", "0.1.0 x"):
            result = subprocess.run(["bash", ROOT / "scripts/package-release.sh", version, self.root / "stage", self.dist],
                                    capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stderr), (1, f"not a version: {version}\n"))


if __name__ == "__main__":
    unittest.main()
