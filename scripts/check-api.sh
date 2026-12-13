#!/usr/bin/env bash
# Check the public default-feature interfaces against the published alpha.8 sources.
set -euo pipefail
cd "$(dirname "$0")/.."
baseline=$(mktemp -d)
trap 'rm -rf "$baseline"' EXIT
git archive 9978067fc4fb822191034fe8ee7a4758f701bcd7 Cargo.toml Cargo.lock crates | tar -xf - -C "$baseline"
cargo semver-checks --package duress-core --package duress-ffi --default-features --baseline-root "$baseline"
