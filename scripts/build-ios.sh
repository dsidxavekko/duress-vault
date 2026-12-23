#!/usr/bin/env bash
# Builds duress-ffi for iOS (device arm64; simulator arm64 + x86_64 for Apple Silicon and Intel Macs), packs
# DuressFFI.xcframework and generates the Swift bindings into the ios/ Swift package. Needs full Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=15.0
TARGETS="aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios"
TARGET="$(scripts/cargo-target-dir.sh)"
source scripts/release-rustflags.sh
for t in $TARGETS; do
  CARGO_ENCODED_RUSTFLAGS="$(release_rustflags)" cargo build -p duress-ffi --release --locked --target "$t"
done

# Swift bindings + C header/modulemap (the interface is the same for every target).
cargo build -p duress-ffi --locked
GEN="$TARGET/uniffi-swift"
rm -rf "$GEN" && mkdir -p "$GEN"
cargo run -q --locked -p duress-ffi --features cli --bin uniffi-bindgen -- \
  generate --library "$TARGET"/debug/libduress_ffi.dylib --language swift --out-dir "$GEN" --no-format

HEADERS="$GEN/headers"
mkdir -p "$HEADERS"
cp "$GEN/duress_ffiFFI.h" "$HEADERS/"
mv "$GEN/duress_ffiFFI.modulemap" "$HEADERS/module.modulemap"

# An XCFramework holds one library per platform, so both simulator architectures go into one fat archive.
SIM="$TARGET/ios-simulator-universal"
mkdir -p "$SIM"
lipo -create "$TARGET"/aarch64-apple-ios-sim/release/libduress_ffi.a "$TARGET"/x86_64-apple-ios/release/libduress_ffi.a \
  -output "$SIM/libduress_ffi.a"
rm -rf ios/DuressFFI.xcframework
xcodebuild -create-xcframework \
  -library "$TARGET"/aarch64-apple-ios/release/libduress_ffi.a -headers "$HEADERS" \
  -library "$SIM/libduress_ffi.a" -headers "$HEADERS" \
  -output ios/DuressFFI.xcframework >/dev/null
mkdir -p ios/Sources/Duress
cp "$GEN/duress_ffi.swift" ios/Sources/Duress/duress_ffi.swift

# Dynamic libraries for the Dart package's build hook (Flutter wraps them into frameworks). The hook is asked for one
# architecture at a time, so the simulator libraries stay separate per architecture.
NATIVE=dart/duress/native/ios
rm -rf "$NATIVE"
mkdir -p "$NATIVE/iphoneos" "$NATIVE/iphonesimulator/arm64" "$NATIVE/iphonesimulator/x86_64"
cp "$TARGET"/aarch64-apple-ios/release/libduress_ffi.dylib "$NATIVE/iphoneos/"
cp "$TARGET"/aarch64-apple-ios-sim/release/libduress_ffi.dylib "$NATIVE/iphonesimulator/arm64/"
cp "$TARGET"/x86_64-apple-ios/release/libduress_ffi.dylib "$NATIVE/iphonesimulator/x86_64/"
# rustc records the build path as the install name; apps load it from their bundle via @rpath.
for lib in "$NATIVE"/iphoneos/libduress_ffi.dylib "$NATIVE"/iphonesimulator/*/libduress_ffi.dylib; do
  install_name_tool -id @rpath/libduress_ffi.dylib "$lib" 2> >(grep -v 'invalidate the code signature' >&2)
done
echo "iOS: ios/DuressFFI.xcframework + Swift sources, and dart/duress/native/ios (Dart/Flutter)"
