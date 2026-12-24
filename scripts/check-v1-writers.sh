#!/usr/bin/env bash
# Reproduce the frozen CI fixture with trusted local release tags.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for n in {1..11}; do
  tag="v0.1.0-alpha.$n"
  mkdir "$work/$tag"
  git archive "$tag" Cargo.toml Cargo.lock crates | tar -x -C "$work/$tag"
  cp tests/compat/write_v1.rs "$work/$tag/crates/duress-core/examples/"
  cargo run --quiet --locked --manifest-path "$work/$tag/Cargo.toml" --target-dir "$work/target" \
    -p duress-core --no-default-features --features insecure-test-rng --example write_v1 -- "$work/$tag.bin"
  cmp tests/compat/v1.bin "$work/$tag.bin"
  echo "$tag matches v1.bin"
done
