#!/usr/bin/env bash
# Builds duress-ffi for iOS (device arm64 + Apple Silicon simulator), packs DuressFFI.xcframework and
# generates the Swift bindings into the ios/ Swift package. Needs full Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=15.0
TARGETS="aarch64-apple-ios aarch64-apple-ios-sim"
for t in $TARGETS; do
  cargo build -p duress-ffi --release --target "$t"
done

# Swift bindings + C header/modulemap (the interface is the same for every target).
cargo build -p duress-ffi
GEN=target/uniffi-swift
rm -rf "$GEN" && mkdir -p "$GEN"
cargo run -q -p duress-ffi --features cli --bin uniffi-bindgen -- \
  generate --library target/debug/libduress_ffi.dylib --language swift --out-dir "$GEN" --no-format

HEADERS="$GEN/headers"
mkdir -p "$HEADERS"
cp "$GEN/duress_ffiFFI.h" "$HEADERS/"
mv "$GEN/duress_ffiFFI.modulemap" "$HEADERS/module.modulemap"

rm -rf ios/DuressFFI.xcframework
ARGS=()
for t in $TARGETS; do
  ARGS+=(-library "target/$t/release/libduress_ffi.a" -headers "$HEADERS")
done
xcodebuild -create-xcframework "${ARGS[@]}" -output ios/DuressFFI.xcframework >/dev/null
mkdir -p ios/Sources/Duress
cp "$GEN/duress_ffi.swift" ios/Sources/Duress/duress_ffi.swift
# Dynamic libraries for the Dart package's build hook (Flutter wraps them into frameworks).
mkdir -p dart/duress/native/ios/iphoneos dart/duress/native/ios/iphonesimulator
cp target/aarch64-apple-ios/release/libduress_ffi.dylib dart/duress/native/ios/iphoneos/
cp target/aarch64-apple-ios-sim/release/libduress_ffi.dylib dart/duress/native/ios/iphonesimulator/
# rustc records the build path as the install name; apps load it from their bundle via @rpath.
for sdk in iphoneos iphonesimulator; do
  install_name_tool -id @rpath/libduress_ffi.dylib "dart/duress/native/ios/$sdk/libduress_ffi.dylib" 2>/dev/null
done
echo "iOS: ios/DuressFFI.xcframework + Swift sources, and dart/duress/native/ios (Dart/Flutter)"
