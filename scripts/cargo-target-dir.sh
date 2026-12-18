#!/usr/bin/env bash
# Prints the directory Cargo builds into: CARGO_TARGET_DIR, build.target-dir from a Cargo config, or the workspace's
# target/. The build scripts read the libraries from here, so they copy what Cargo has just built.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo metadata --format-version 1 --no-deps --locked |
  python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
