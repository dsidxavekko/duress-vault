#!/usr/bin/env bash
# Builds duress-ffi for Android (arm64-v8a, armeabi-v7a, x86_64) and generates the Kotlin bindings into
# the android/duress library. Needs ANDROID_NDK_HOME (or ANDROID_HOME with an ndk/ folder) and cargo-ndk.
set -euo pipefail
cd "$(dirname "$0")/.."
# The standard library locks files on Android only since Rust 1.98. Older versions compile, but there every operation on
# a vault file fails with "lock() not supported".
rust=$(rustc --version)
IFS=. read -r major minor _ <<<"${rust#rustc }"
if [ "$major" -eq 1 ] && [ "$minor" -lt 98 ]; then
  echo "Android needs Rust 1.98 or newer (File::lock); found $rust" >&2
  exit 1
fi
# The same SDK and NDK that `tools/duress doctor --platform android` checks.
paths="$(python3 -I tools/duress android-paths)"
ANDROID_HOME="${paths%%$'\n'*}"
ANDROID_NDK_HOME="${paths#*$'\n'}"
export ANDROID_HOME ANDROID_NDK_HOME
source scripts/release-rustflags.sh
TARGET="$(scripts/cargo-target-dir.sh)"
CARGO_ENCODED_RUSTFLAGS="$(release_rustflags)" \
  cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -P 24 -o android/duress/src/main/jniLibs build -p duress-ffi --release --locked
cargo build -p duress-ffi --locked
case "$(uname)" in Darwin) HOST_LIB="$TARGET/debug/libduress_ffi.dylib" ;; *) HOST_LIB="$TARGET/debug/libduress_ffi.so" ;; esac
cargo run -q --locked -p duress-ffi --features cli --bin uniffi-bindgen -- \
  generate --library "$HOST_LIB" --language kotlin --out-dir android/duress/src/main/kotlin --no-format
# Stage the same libraries for the Dart package's build hook (Flutter apps).
for abi in arm64-v8a armeabi-v7a x86_64; do
  mkdir -p "dart/duress/native/android/$abi"
  cp "android/duress/src/main/jniLibs/$abi/libduress_ffi.so" "dart/duress/native/android/$abi/"
done
echo "Android libraries: android/duress (Kotlin) and dart/duress/native/android (Dart/Flutter)"
