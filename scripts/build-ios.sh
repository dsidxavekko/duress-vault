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
cp "$GEN/duress_ffi.swift" ios/Sources/Duress/duress_ffi.swift
echo "ios/DuressFFI.xcframework and ios/Sources/Duress/duress_ffi.swift are ready"
