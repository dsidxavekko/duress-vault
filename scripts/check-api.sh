#!/usr/bin/env bash
# Check the public default-feature interfaces against the published alpha.9 sources.
set -euo pipefail
cd "$(dirname "$0")/.."
baseline=$(mktemp -d)
trap 'rm -rf "$baseline"' EXIT
git archive b27bfd79efaeb68d3faa1f6079b148ab26eb4e2f Cargo.toml Cargo.lock crates | tar -xf - -C "$baseline"
cargo semver-checks --package duress-core --package duress-ffi --default-features --baseline-root "$baseline"
