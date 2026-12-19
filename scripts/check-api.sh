#!/usr/bin/env bash
# Check the public default-feature interfaces against the published alpha.10 sources.
set -euo pipefail
cd "$(dirname "$0")/.."
baseline=$(mktemp -d)
trap 'rm -rf "$baseline"' EXIT
git archive 4344e43912c7733e1447ffb262e795a9253a0cbd Cargo.toml Cargo.lock crates | tar -xf - -C "$baseline"
cargo semver-checks --package duress-core --package duress-ffi --default-features --baseline-root "$baseline"
