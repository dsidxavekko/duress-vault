#!/usr/bin/env bash
# Builds duress-ffi for Android (arm64-v8a, armeabi-v7a, x86_64) and generates the Kotlin bindings into
# the android/duress library. Needs ANDROID_NDK_HOME (or ANDROID_HOME with an ndk/ folder) and cargo-ndk.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_HOME:=/opt/homebrew/share/android-commandlinetools}"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$(ls "$ANDROID_HOME/ndk" | sort -V | tail -1)"
fi
export ANDROID_HOME ANDROID_NDK_HOME
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P 24 -o android/duress/src/main/jniLibs build -p duress-ffi --release --locked
cargo build -p duress-ffi --locked
case "$(uname)" in Darwin) HOST_LIB=target/debug/libduress_ffi.dylib ;; *) HOST_LIB=target/debug/libduress_ffi.so ;; esac
cargo run -q --locked -p duress-ffi --features cli --bin uniffi-bindgen -- \
  generate --library "$HOST_LIB" --language kotlin --out-dir android/duress/src/main/kotlin --no-format
# Stage the same libraries for the Dart package's build hook (Flutter apps).
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "dart/duress/native/android/$abi"
  cp "android/duress/src/main/jniLibs/$abi/libduress_ffi.so" "dart/duress/native/android/$abi/"
done
echo "Android libraries: android/duress (Kotlin) and dart/duress/native/android (Dart/Flutter)"
