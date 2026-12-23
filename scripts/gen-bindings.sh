#!/usr/bin/env bash
# Builds duress-ffi and generates bindings:
#   Python, Kotlin, Swift -> bindings/<language>   (uniffi-bindgen)
#   Dart                  -> dart/duress/lib/src   (uniffi-dart), library copied to dart/duress/native
# Choose languages with LANGUAGES="python dart" (default: all).
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE="${PROFILE:-debug}"
LANGUAGES="${LANGUAGES:-python kotlin swift dart}"
source scripts/release-rustflags.sh
if [ "$PROFILE" = release ]; then
  CARGO_ENCODED_RUSTFLAGS="$(release_rustflags)" cargo build -p duress-ffi --release --locked
else
  cargo build -p duress-ffi --locked
fi
TARGET="$(scripts/cargo-target-dir.sh)"
case "$(uname)" in
  Darwin) LIB="$TARGET/$PROFILE/libduress_ffi.dylib" ;;
  *) LIB="$TARGET/$PROFILE/libduress_ffi.so" ;;
esac
for lang in $LANGUAGES; do
  case "$lang" in
    dart)
      cargo run -q --locked -p duress-dart-gen -- "$LIB" dart/duress/lib/src
      mkdir -p dart/duress/native
      cp "$LIB" dart/duress/native/
      # rustc records the build path as the install name, see build-ios.sh.
      if [ "$(uname)" = Darwin ]; then
        install_name_tool -id @rpath/libduress_ffi.dylib dart/duress/native/libduress_ffi.dylib \
          2> >(grep -v 'invalidate the code signature' >&2)
      fi
      ;;
    *)
      cargo run -q --locked -p duress-ffi --features cli --bin uniffi-bindgen -- \
        generate --library "$LIB" --language "$lang" --out-dir "bindings/$lang" --no-format
      [ "$lang" = python ] && cp "$LIB" bindings/python/
      ;;
  esac
done
echo "bindings generated for: $LANGUAGES"
