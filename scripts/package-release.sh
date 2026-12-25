#!/usr/bin/env bash
# Packs release assets from the pieces staged by the build jobs of .github/workflows/release.yml.
#   scripts/package-release.sh <version> <staged-dir> <out-dir>
# <staged-dir> holds:
#   android/duress-release.aar
#   ios/{Package.swift,Sources,Tests,DuressFFI.xcframework}
#   dart/lib/src/{duress_ffi.dart,uniffi_runtime.dart}
#   dart/native/{libduress_ffi.so,libduress_ffi.dylib,android/<abi>/…,ios/<sdk>/…}
# Produces in <out-dir>: duress-android-<v>.aar, duress-ios-<v>.zip, duress-dart-<v>.zip, SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="$1"
# The version becomes part of file names.
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "not a version: $VERSION" >&2; exit 1; }
IN="$(cd "$2" && pwd)"
mkdir -p "$3"
OUT="$(cd "$3" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

need() { [ -e "$IN/$1" ] || { echo "missing staged file: $1" >&2; exit 1; }; }
for f in android/duress-release.aar ios/Package.swift ios/DuressFFI.xcframework ios/Sources/Duress/duress_ffi.swift \
  ios/Sources/Duress/PrivacyInfo.xcprivacy ios/Tests/DuressTests/DuressTests.swift \
  dart/lib/src/duress_ffi.dart dart/lib/src/uniffi_runtime.dart dart/native/libduress_ffi.so dart/native/libduress_ffi.dylib \
  dart/native/android/arm64-v8a/libduress_ffi.so dart/native/android/armeabi-v7a/libduress_ffi.so \
  dart/native/android/x86_64/libduress_ffi.so dart/native/ios/iphoneos/libduress_ffi.dylib \
  dart/native/ios/iphonesimulator/arm64/libduress_ffi.dylib dart/native/ios/iphonesimulator/x86_64/libduress_ffi.dylib; do
  need "$f"
done

# Android: the library as an AAR (Kotlin bindings + .so for arm64-v8a, armeabi-v7a, x86_64).
cp "$IN/android/duress-release.aar" "$OUT/duress-android-$VERSION.aar"

# iOS: a Swift package to add as a local package (XCFramework for iPhone and the simulator on Apple Silicon and Intel Macs).
IOS="$WORK/duress-ios-$VERSION"
mkdir -p "$IOS"
cp -R "$IN/ios/." "$IOS/"
cp LICENSE-MIT "$IOS/" && cp LICENSE "$IOS/LICENSE-APACHE"
# Finder leaves these in a working copy, and the verifier refuses every file it does not expect.
find "$IOS" -name .DS_Store -delete
# Always start fresh. Updating an existing zip would retain files removed since the previous build.
(cd "$WORK" && zip -qry "duress-ios-$VERSION.zip" "duress-ios-$VERSION")
mv "$WORK/duress-ios-$VERSION.zip" "$OUT/"

# Dart/Flutter: the package with generated bindings and prebuilt libraries for its build hook.
DART="$WORK/duress-dart-$VERSION"
mkdir -p "$DART"
cp -R dart/duress/pubspec.yaml dart/duress/analysis_options.yaml dart/duress/hook dart/duress/lib dart/duress/test "$DART/"
cp -R "$IN/dart/." "$DART/"
find "$DART" -name .DS_Store -delete
# Stamp only the staged copy, including pre-release and rehearsal suffixes.
python3 -I - "$DART/pubspec.yaml" "$VERSION" <<'PYTHON'
from pathlib import Path
import sys

path, version = Path(sys.argv[1]), sys.argv[2]
lines = path.read_text(encoding="utf-8").splitlines()
base = version.split("-", 1)[0]
if [line for line in lines if line.startswith("version:")] != [f"version: {base}"]:
    sys.exit(f"Expected Dart package base version {base}")
lines[lines.index(f"version: {base}")] = f"version: {version}"
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PYTHON
# Checksums of the prebuilt libraries inside the package, for checking an unpacked or vendored copy:
# (cd native && shasum -a 256 -c SHA256SUMS)
(cd "$DART/native" && find . -type f \( -name '*.so' -o -name '*.dylib' -o -name '*.dll' \) | LC_ALL=C sort \
  | sed 's|^\./||' | xargs shasum -a 256 > SHA256SUMS)
cp LICENSE-MIT "$DART/" && cp LICENSE "$DART/LICENSE-APACHE"
(cd "$WORK" && zip -qry "duress-dart-$VERSION.zip" "duress-dart-$VERSION")
mv "$WORK/duress-dart-$VERSION.zip" "$OUT/"

(cd "$OUT" && shasum -a 256 duress-android-"$VERSION".aar duress-ios-"$VERSION".zip duress-dart-"$VERSION".zip > SHA256SUMS)
python3 -I scripts/verify_release.py "$VERSION" "$OUT"
echo "release assets in $OUT:"
ls -l "$OUT"
