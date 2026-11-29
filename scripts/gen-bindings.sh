#!/usr/bin/env bash
# Builds duress-ffi and generates UniFFI bindings into bindings/<language>.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE="${PROFILE:-debug}"
if [ "$PROFILE" = release ]; then cargo build -p duress-ffi --release; else cargo build -p duress-ffi; fi
case "$(uname)" in
  Darwin) LIB="target/$PROFILE/libduress_ffi.dylib" ;;
  *) LIB="target/$PROFILE/libduress_ffi.so" ;;
esac
for lang in ${LANGUAGES:-python kotlin swift}; do
  cargo run -q -p duress-ffi --features cli --bin uniffi-bindgen -- \
    generate --library "$LIB" --language "$lang" --out-dir "bindings/$lang" --no-format
done
cp "$LIB" bindings/python/
echo "bindings written to bindings/"
