#!/usr/bin/env bash
# Compare a trusted local release tag with this checkout on the same host.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:-v0.1.0-alpha.11}"
[[ "$tag" =~ ^v[0-9][0-9a-zA-Z.-]*$ ]] || { echo "Expected a release tag" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive "refs/tags/$tag" Cargo.toml Cargo.lock crates | tar -x -C "$work"
cp crates/duress-core/examples/bench_v1.rs "$work/crates/duress-core/examples/"
build() {
  cargo build --locked --release --manifest-path "$1/Cargo.toml" --target-dir "$2" -p duress-core --example bench_v1
}
build "$work" "$work/target"
build . target
for _ in 1 2 3; do
  "$work/target/release/examples/bench_v1" >> "$work/baseline"
  target/release/examples/bench_v1 >> "$work/current"
done
python3 - "$work" "$tag" <<'PY'
from pathlib import Path
from statistics import median
import sys

def read(name):
    samples = {}
    for line in (Path(sys.argv[1]) / name).read_text().splitlines():
        operation, value = line.split()
        samples.setdefault(operation, []).append(int(value))
    return {key: median(values) for key, values in samples.items()}

base, current = read("baseline"), read("current")
print("### V1 performance (median µs)\n")
print(f"| Operation | {sys.argv[2]} | Checkout | Change |\n| --- | ---: | ---: | ---: |")
for key, value in base.items():
    delta = current[key] / value - 1
    print(f"| {key} | {value} | {current[key]} | {delta:+.1%} |")
print("\nPositive values mean slower operations. Repeat unexpected changes on a quiet host.")
PY
