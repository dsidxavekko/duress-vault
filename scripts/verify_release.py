"""Check the packaged release before upload. Uses only the Python standard library."""

import argparse
import hashlib
import io
from pathlib import Path
import re
import struct
from zipfile import BadZipFile, ZipFile

ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
NATIVE = {
    "libduress_ffi.so", "libduress_ffi.dylib",
    *(f"android/{abi}/libduress_ffi.so" for abi in ABIS),
    *(f"ios/{sdk}/libduress_ffi.dylib" for sdk in ("iphoneos", "iphonesimulator/arm64", "iphonesimulator/x86_64")),
}

# What each library must be: (format, CPUs), with the platform for Apple. A swapped or wrong file has valid checksums.
ELF_ABI = {"arm64-v8a": (64, 183), "armeabi-v7a": (32, 40), "x86_64": (64, 62)}
CPUS = {0x0100000C: "arm64", 0x01000007: "x86_64"}
MACOS, IOS, SIMULATOR = 1, 2, 7
DYLIBS = {
    "libduress_ffi.dylib": (MACOS, "arm64"),
    "ios/iphoneos/libduress_ffi.dylib": (IOS, "arm64"),
    "ios/iphonesimulator/arm64/libduress_ffi.dylib": (SIMULATOR, "arm64"),
    "ios/iphonesimulator/x86_64/libduress_ffi.dylib": (SIMULATOR, "x86_64"),
}
PAGE = 16 * 1024  # Android devices with 16 KB pages do not load a 64-bit library aligned to less
API = "ffi_duress_ffi_uniffi_contract_version"
# The UniFFI interface, the two functions the Dart bindings call directly (crates/duress-ffi/src/dart_isolates.rs) and
# what the secp256k1 C library exports; anything else was not meant to be public.
EXPORTS = re.compile(r"(uniffi|ffi|UNIFFI_META)_\w+|duress_ffi_dart_(enter|new_isolate)|rustsecp256k1\w*")
HOME = re.compile(rb"/(?:Users|home)/[\w.-]+/")

# Everything scripts/package-release.sh and the Gradle build put into the assets; a new file must be added here.
# Directory entries are allowed besides these.
LICENSES = {"LICENSE-MIT", "LICENSE-APACHE"}
AAR_FILES = {"AndroidManifest.xml", "classes.jar", "proguard.txt", "R.txt",
             "META-INF/com/android/build/gradle/aar-metadata.properties",
             *(f"jni/{abi}/libduress_ffi.so" for abi in ABIS)}
# classes.jar: the classes of android/duress/src/main, with whatever Kotlin nests in them after a `$`. The generator names
# its helpers by a prefix; everything else is listed, so a new public type must be added here.
GENERATED_CLASSES = (
    "Admin", "CheckOutcome", "CreateConfig", "Disposable", "DuressException", "Duress_ffiKt", "ForeignBytes",
    "IntegrityCheckingUniffiLib", "InternalException", "KdfConfig", "NoHandle", "PinProblem", "PinRule", "Profile",
    "ProfileInfo", "ProfileKind", "RustBuffer", "Session", "StorageCheck", "StorageException", "Vault", "VaultConfig", "VaultStorage", "VaultStorageImpl", "AdminInterface", "SessionInterface",
    "VaultInterface")
CHECK_CLASSES = ("CheckReportKt", "PinScenarioKt", "ScenarioReport", "ScenarioScreen", "ScenarioStep", "TimingCheckKt",
                 "TimingPair", "TimingReport")
JAR_FILES = re.compile(
    rf"uniffi/duress_ffi/(?:{'|'.join(GENERATED_CLASSES)}|(?:FfiConverter|Uniffi|uniffi)\w*)(?:\$[\w$-]*)?\.class|"
    rf"io/duress/check/(?:{'|'.join(CHECK_CLASSES)})(?:\$[\w$-]*)?\.class|META-INF/[\w.-]+\.kotlin_module")
FRAMEWORK = "DuressFFI.xcframework"
SLICES = ("ios-arm64", "ios-arm64_x86_64-simulator")
IOS_FILES = LICENSES | {
    "Package.swift", "Sources/Duress/duress_ffi.swift", "Sources/Duress/PrivacyInfo.xcprivacy",
    "Tests/DuressTests/DuressTests.swift", "Tests/DuressTests/IntegrationExample.swift",
    "Tests/DuressTests/MigrationExample.swift", f"{FRAMEWORK}/Info.plist",
    *(f"{FRAMEWORK}/{arch}/{part}" for arch in SLICES
      for part in ("libduress_ffi.a", "Headers/module.modulemap", "Headers/duress_ffiFFI.h"))}
DART_REQUIRED = LICENSES | {
    "pubspec.yaml", "hook/build.dart", "lib/duress.dart", "lib/src/duress_ffi.dart", "lib/src/uniffi_runtime.dart",
    "native/SHA256SUMS", *("native/" + n for n in NATIVE)}
DART_FILES = DART_REQUIRED | {
    "analysis_options.yaml", "lib/check_report.dart", "lib/pin_scenario.dart", "lib/timing_check.dart",
    *(f"test/{name}_test.dart" for name in ("bindings_patches", "duress", "isolates", "pin_scenario", "timing_check"))}


def check_exports(names):
    if API not in names:
        raise ValueError(f"{API} is not exported")
    extra = sorted(n for n in names if not EXPORTS.fullmatch(n))
    if extra:
        raise ValueError(f"unexpected exported symbols: {extra[:5]}")


def check_end(data, end):
    if len(data) > end:
        raise ValueError(f"{len(data) - end} bytes appended after the end of the file")


def text_at(data, offset):
    return data[offset:data.index(b"\0", offset)].decode("ascii")


def check_elf(data, bits, machine, page=0):
    if data[:4] != b"\x7fELF" or data[4] != bits // 32 or data[5] != 1:
        raise ValueError(f"not a {bits}-bit little-endian ELF file")
    found = struct.unpack_from("<H", data, 18)[0]
    if found != machine:
        raise ValueError(f"wrong CPU: ELF machine {found}, expected {machine}")
    wide = bits == 64
    phoff, shoff = struct.unpack_from("<QQ" if wide else "<II", data, 32 if wide else 28)
    phsize, phnum, shsize, shnum = struct.unpack_from("<HHHH", data, 54 if wide else 42)
    for i in range(phnum):
        at = phoff + i * phsize
        align = struct.unpack_from("<Q" if wide else "<I", data, at + (48 if wide else 28))[0]
        if struct.unpack_from("<I", data, at)[0] == 1 and align < page:  # PT_LOAD
            raise ValueError(f"segment aligned to {align} bytes, expected {page}")
    sections = [struct.unpack_from("<IIQQQQIIQQ" if wide else "<IIIIIIIIII", data, shoff + i * shsize)
                for i in range(shnum)]
    # Nothing may follow what the headers describe. lld and llvm-strip leave no padding at the end.
    end = max(phoff + phnum * phsize, shoff + shnum * shsize)
    for i in range(phnum):
        at = phoff + i * phsize
        offset = struct.unpack_from("<Q" if wide else "<I", data, at + (8 if wide else 4))[0]
        end = max(end, offset + struct.unpack_from("<Q" if wide else "<I", data, at + (32 if wide else 16))[0])
    for section in sections:
        if section[1] not in (0, 8):  # SHT_NULL and SHT_NOBITS occupy no bytes in the file
            end = max(end, section[4] + section[5])
    check_end(data, end)
    names = set()
    for section in sections:
        if section[1] != 11:  # SHT_DYNSYM
            continue
        strings = sections[section[6]][4]
        for at in range(section[4], section[4] + section[5], section[9]):
            name, info, index = (struct.unpack_from("<IBxH", data, at) if wide else
                                 struct.unpack_from("<I8xBxH", data, at))
            if index and info >> 4 in (1, 2):  # defined, global or weak
                names.add(text_at(data, strings + name))
    check_exports(names)


def macho(data):
    """CPU, platform (None if not recorded), defined external symbols and end of the segments of a 64-bit Mach-O file."""
    magic, cpu, _, _, commands = struct.unpack_from("<IIIII", data)
    if magic != 0xFEEDFACF:
        raise ValueError("not a 64-bit Mach-O file")
    platform, names, at, end = None, set(), 32, 0
    for _ in range(commands):
        command, size = struct.unpack_from("<II", data, at)
        if command == 0x19:  # LC_SEGMENT_64; the last one, __LINKEDIT, holds the code signature
            end = max(end, sum(struct.unpack_from("<QQ", data, at + 40)))  # file offset + size
        elif command == 0x32:  # LC_BUILD_VERSION
            platform = struct.unpack_from("<I", data, at + 8)[0]
        elif command == 0x2:  # LC_SYMTAB
            symbols, count, strings = struct.unpack_from("<III", data, at + 8)
            for i in range(count):
                name, kind = struct.unpack_from("<IB", data, symbols + i * 16)
                if kind & 0xE0 == 0 and kind & 1 and kind & 0xE:  # external and defined, not a debug entry
                    names.add(text_at(data, strings + name).removeprefix("_"))
        at += size
    return CPUS.get(cpu, hex(cpu)), platform, names, end


def check_dylib(data, platform, cpu):
    found_cpu, found_platform, names, end = macho(data)
    if (found_platform, found_cpu) != (platform, cpu):
        raise ValueError(f"built for platform {found_platform} on {found_cpu}, expected {platform} on {cpu}")
    check_end(data, end)
    check_exports(names)


def archive_members(data):
    if data[:8] != b"!<arch>\n":
        raise ValueError("not a static library")
    at = 8
    while at + 60 <= len(data):
        name, size = data[at:at + 16].decode("ascii").strip(), int(data[at + 48:at + 58])
        if size < 0 or at + 60 + size > len(data):
            raise ValueError("a member of the static library is cut off")
        body = data[at + 60:at + 60 + size]
        if name.startswith("#1/"):  # BSD: the name precedes the contents
            length = int(name[3:])
            name, body = body[:length].rstrip(b"\0").decode("utf-8"), body[length:]
        yield name, body
        at += 60 + size + size % 2
    check_end(data, at)


def check_static(data, platform, cpus):
    """Every member but the symbol table must be an object file for the right platform, and nothing may follow."""
    slices = [data]
    if data[:4] == b"\xca\xfe\xba\xbe":  # a fat file: one library per CPU
        count = struct.unpack_from(">I", data, 4)[0]
        places = [struct.unpack_from(">II", data, 16 + 20 * i) for i in range(count)]
        slices = [data[offset:offset + size] for offset, size in places]
        check_end(data, max((offset + size for offset, size in places), default=8))
    found = set()
    for part in slices:
        members = list(archive_members(part))
        if members and members[0][0].startswith("__.SYMDEF"):
            del members[0]
        other = [name for name, body in members if body[:4] != b"\xcf\xfa\xed\xfe"]
        if other:
            raise ValueError(f"members that are not object files: {other[:5]}")
        objects = [macho(body) for _, body in members]
        cpu = {o[0] for o in objects}
        if len(cpu) != 1 or {o[1] for o in objects} - {platform, None}:
            raise ValueError(f"objects for {sorted(cpu)}, platforms {sorted({o[1] for o in objects}, key=str)}, "
                             f"expected platform {platform}")
        if not any(API in o[2] for o in objects):
            raise ValueError(f"{API} is not defined for {sorted(cpu)}")
        found |= cpu
    if found != cpus:
        raise ValueError(f"built for {sorted(found)}, expected {sorted(cpus)}")


def check_native(archive, name, check, *expected):
    data = archive.read(name)
    try:
        check(data, *expected)
    except (IndexError, struct.error) as error:
        raise ValueError(f"{name}: damaged library: {error}") from error
    except ValueError as error:
        raise ValueError(f"{name}: {error}") from error
    home = HOME.search(data)
    if home:
        raise ValueError(f"{name}: contains a path of the build machine: {home[0].decode()}")


def check_android(archive, name, abi):
    bits, machine = ELF_ABI[abi]
    check_native(archive, name, check_elf, bits, machine, PAGE if bits == 64 else 0)


def check_sums(manifest, files, open_file):
    expected = []
    for name in files:
        digest = hashlib.sha256()
        with open_file(name) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        expected.append(f"{digest.hexdigest()}  {name}")
    expected.sort()
    if sorted(manifest.decode("utf-8").splitlines()) != expected:
        raise ValueError(f"SHA256SUMS mismatch for {', '.join(sorted(files))}")


def check_archive(archive, required, allowed, root="", label=""):
    """`allowed` tells whether a file, named without `root`, belongs in the archive."""
    names = archive.namelist()
    if len(set(names)) != len(names):
        raise ValueError("duplicate archive member")
    for name in names:
        if not name.startswith(root) or name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"unexpected archive path {name}")
        directory = name.endswith("/") and archive.getinfo(name).file_size == 0
        if not directory and not allowed(name.removeprefix(root)):
            raise ValueError(f"unexpected archive member {label}{name}")
    for name in sorted(required):
        if archive.getinfo(root + name).file_size == 0:
            raise ValueError(f"empty member {root}{name}")
    bad = archive.testzip()
    if bad:
        raise ValueError(f"CRC mismatch for {bad}")


def verify(directory, version):
    android = f"duress-android-{version}.aar"
    ios = f"duress-ios-{version}"
    dart = f"duress-dart-{version}"
    assets = [android, ios + ".zip", dart + ".zip"]
    actual = {p.name for p in directory.iterdir()}
    expected = {*assets, "SHA256SUMS"}
    if actual != expected:
        raise ValueError(f"unexpected or missing release assets: missing={sorted(expected - actual)}, "
                         f"unexpected={sorted(actual - expected)}")
    check_sums((directory / "SHA256SUMS").read_bytes(), assets, lambda name: (directory / name).open("rb"))

    with ZipFile(directory / android) as aar:
        check_archive(aar, {"AndroidManifest.xml", "classes.jar", "proguard.txt",
                            *(f"jni/{abi}/libduress_ffi.so" for abi in ABIS)}, AAR_FILES.__contains__)
        with ZipFile(io.BytesIO(aar.read("classes.jar"))) as jar:
            check_archive(jar, {"uniffi/duress_ffi/Vault.class"}, JAR_FILES.fullmatch, label="classes.jar: ")
        for abi in ABIS:
            check_android(aar, f"jni/{abi}/libduress_ffi.so", abi)

    with ZipFile(directory / (ios + ".zip")) as package:
        check_archive(package, IOS_FILES, IOS_FILES.__contains__, ios + "/")
        for arch, platform, cpus in zip(SLICES, (IOS, SIMULATOR), ({"arm64"}, {"arm64", "x86_64"})):
            check_native(package, f"{ios}/{FRAMEWORK}/{arch}/libduress_ffi.a", check_static, platform, cpus)

    with ZipFile(directory / (dart + ".zip")) as package:
        check_archive(package, DART_REQUIRED, DART_FILES.__contains__, dart + "/")
        manifest = package.read(dart + "/pubspec.yaml").decode("utf-8")
        versions = [line.split(":", 1)[1].strip() for line in manifest.splitlines() if line.startswith("version:")]
        if versions != [version]:
            raise ValueError(f"Dart pubspec version: expected {version}, found {versions}")
        root = dart + "/native/"
        check_sums(package.read(root + "SHA256SUMS"), NATIVE, lambda name: package.open(root + name))
        check_native(package, root + "libduress_ffi.so", check_elf, *ELF_ABI["x86_64"])
        for abi in ABIS:
            check_android(package, f"{root}android/{abi}/libduress_ffi.so", abi)
        for name, expected in DYLIBS.items():
            check_native(package, root + name, check_dylib, *expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        verify(args.directory, args.version)
    except (OSError, ValueError, KeyError, BadZipFile) as error:
        parser.exit(1, f"Release verification failed: {error}\n")
    print(f"Verified Android, iOS and Dart assets for {args.version}")
