"""Check the packaged release before upload. Uses only the Python standard library."""

import argparse
import hashlib
import io
from pathlib import Path
from zipfile import BadZipFile, ZipFile

ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
NATIVE = {
    "libduress_ffi.so", "libduress_ffi.dylib",
    *(f"android/{abi}/libduress_ffi.so" for abi in ABIS),
    *(f"ios/{sdk}/libduress_ffi.dylib" for sdk in ("iphoneos", "iphonesimulator/arm64", "iphonesimulator/x86_64")),
}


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


def check_archive(archive, required, root=""):
    names = archive.namelist()
    if len(set(names)) != len(names):
        raise ValueError("duplicate archive member")
    for name in names:
        if not name.startswith(root) or name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"unexpected archive path {name}")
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
                            *(f"jni/{abi}/libduress_ffi.so" for abi in ABIS)})
        with ZipFile(io.BytesIO(aar.read("classes.jar"))) as jar:
            check_archive(jar, {"uniffi/duress_ffi/Vault.class"})

    licenses = {"LICENSE-MIT", "LICENSE-APACHE"}
    with ZipFile(directory / (ios + ".zip")) as package:
        framework = "DuressFFI.xcframework"
        required = licenses | {"Package.swift", "Sources/Duress/duress_ffi.swift", f"{framework}/Info.plist",
                               "Tests/DuressTests/DuressTests.swift", "Tests/DuressTests/IntegrationExample.swift"}
        for arch in ("ios-arm64", "ios-arm64_x86_64-simulator"):
            for part in ("libduress_ffi.a", "Headers/module.modulemap", "Headers/duress_ffiFFI.h"):
                required.add(f"{framework}/{arch}/{part}")
        check_archive(package, required, ios + "/")

    with ZipFile(directory / (dart + ".zip")) as package:
        required = licenses | {"pubspec.yaml", "hook/build.dart", "lib/duress.dart", "lib/src/duress_ffi.dart",
                               "lib/src/uniffi_runtime.dart", "native/SHA256SUMS", *("native/" + n for n in NATIVE)}
        check_archive(package, required, dart + "/")
        manifest = package.read(dart + "/pubspec.yaml").decode("utf-8")
        versions = [line.split(":", 1)[1].strip() for line in manifest.splitlines() if line.startswith("version:")]
        if versions != [version]:
            raise ValueError(f"Dart pubspec version: expected {version}, found {versions}")
        root = dart + "/native/"
        libraries = {n.removeprefix(root) for n in package.namelist()
                 if n.startswith(root) and n.endswith((".so", ".dylib", ".dll"))}
        if libraries != NATIVE:
            raise ValueError(f"Dart native libraries: missing {sorted(NATIVE - libraries)}, "
                             f"unexpected {sorted(libraries - NATIVE)}")
        check_sums(package.read(root + "SHA256SUMS"), libraries, lambda name: package.open(root + name))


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
