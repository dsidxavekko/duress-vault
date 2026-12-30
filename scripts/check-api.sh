#!/usr/bin/env bash
# Check the public default-feature interfaces against the published alpha.11 sources.
set -euo pipefail
cd "$(dirname "$0")/.."
baseline=$(mktemp -d)
trap 'rm -rf "$baseline"' EXIT
git archive d15f793ea37a48c2098181d5de2f448a18913abf Cargo.toml Cargo.lock crates | tar -xf - -C "$baseline"
# Breaking changes made on purpose since then, applied to the baseline so that every other one still fails the check.
# VaultStorage.delete (CHANGELOG, Unreleased, Changed): an app must be able to erase a vault in its own storage.
python3 -I - "$baseline/crates/duress-ffi/src/lib.rs" <<'PY'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
store = "    fn store(&self, bytes: Vec<u8>) -> std::result::Result<(), StorageError>;\n"
if text.count(store) != 1:
    sys.exit("check-api.sh: VaultStorage.store not found in the baseline")
delete = "    fn delete(&self) -> std::result::Result<(), StorageError>;\n"
open(path, "w", encoding="utf-8").write(text.replace(store, store + delete))
PY
cargo semver-checks --package duress-core --package duress-ffi --default-features --baseline-root "$baseline"
