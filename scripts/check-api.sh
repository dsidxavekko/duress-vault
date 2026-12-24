#!/usr/bin/env bash
# Check the public default-feature interfaces against the published alpha.11 sources.
set -euo pipefail
cd "$(dirname "$0")/.."
baseline=$(mktemp -d)
trap 'rm -rf "$baseline"' EXIT
git archive d15f793ea37a48c2098181d5de2f448a18913abf Cargo.toml Cargo.lock crates | tar -xf - -C "$baseline"
cargo semver-checks --package duress-core --package duress-ffi --default-features --baseline-root "$baseline"
