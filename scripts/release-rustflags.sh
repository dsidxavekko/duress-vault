# Sourced by the build scripts before a release build. Rust puts source paths into panic messages, and they survive
# stripping: without this, a library built on a developer's machine carries the name of the home folder. The last
# matching prefix wins, so the home folder comes first. Flags already in RUSTFLAGS are kept.
# (Cargo's own trim-paths is not stable yet.)
# shellcheck shell=bash
release_rustflags() {
  local sep=$'\x1f' flags=${CARGO_ENCODED_RUSTFLAGS:-} pair
  if [ -z "$flags" ] && [ -n "${RUSTFLAGS:-}" ]; then
    read -ra words <<<"$RUSTFLAGS"
    flags=$(IFS=$sep; echo "${words[*]}")
  fi
  for pair in "$HOME=/user" "${CARGO_HOME:-$HOME/.cargo}=/cargo" "${RUSTUP_HOME:-$HOME/.rustup}=/rustup" "$PWD=/duress-vault"; do
    flags+="${flags:+$sep}--remap-path-prefix=$pair"
  done
  printf '%s' "$flags"
}
