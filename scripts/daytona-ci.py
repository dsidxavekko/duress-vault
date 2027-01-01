"""Run one budgeted Linux check on Daytona v2.

The check is picked from a fixed list (``DAYTONA_CHECK``); each one has its own command timeout, and the
sandbox's lifetime is set a few minutes above it, so a run's maximum cost is known before it starts.
"""
import os
import re
import shlex
import time

from daytona import Daytona, DaytonaConfig
from daytona.v2 import NotFoundError, Resources

REPO = "https://github.com/dsidxavekko/duress-vault.git"
RUST = "1.100.1"
REGION = "eu"
# The import of an image needs one site: Daytona refuses "eu" as too broad for it. The sandbox may run anywhere in
# REGION.
IMAGE_REGION = "eu-central-fra-1"
# Debian 12 with git, curl and a C compiler, pinned by digest (tag "bookworm" of 2026-12-19). Daytona imports it once
# under a name made from the digest, and later runs use the import.
IMAGE = "buildpack-deps@sha256:7b33840603e93b1a5ce7bcca1ea536e8bfcc2c2916f176a361641678fb125e4a"
IMAGE_NAME = f"duress-ci-{IMAGE.split(':')[1][:12]}"
# rustup-init is fetched as a versioned binary and checked against these SHA-256 values, which are the contents of
# https://static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init.sha256 as published for 1.29.4.
RUSTUP = "1.29.4"
RUSTUP_SHA256 = {
    "x86_64-unknown-linux-gnu": "dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13",
    "aarch64-unknown-linux-gnu": "62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125",
}

# name -> (command timeout in seconds, shell commands run in the checked-out repository)
CHECKS = {
    # The same two test runs as the GitHub "Rust" job.
    "rust": (900, """
cargo test --locked --workspace --features duress-core/insecure-test-rng
cargo test --locked -p duress-core
"""),
    # Every published alpha writer must still produce the frozen v1 fixture byte for byte.
    "v1-writers": (1500, """
unset RUSTFLAGS  # old releases are rebuilt as published; new compiler warnings are not failures here
for n in 1 2 3 4 5 6 7 8 9 10 11; do
  git fetch -q --depth=1 origin "refs/tags/v0.1.0-alpha.$n:refs/tags/v0.1.0-alpha.$n"
done
scripts/check-v1-writers.sh
"""),
    # The statistical unlock-timing tests, three times in a row on different hardware than GitHub's.
    "timing-repeat": (1500, """
for i in 1 2 3; do
  echo "timing round $i"
  cargo test --locked -p duress-core --release --test timing -- --ignored --test-threads=1
done
"""),
    # The model-based property test with a fresh random seed each round, for a fixed ten-minute budget.
    "model-soak": (1500, """
cargo test --locked -p duress-core --release --features insecure-test-rng --test model --no-run
deadline=$((SECONDS + 600))
rounds=0
while [ "$rounds" -eq 0 ] || [ "$SECONDS" -lt "$deadline" ]; do
  rounds=$((rounds + 1))
  cargo test --locked -p duress-core --release --features insecure-test-rng --test model -q
done
echo "model-soak passed $rounds rounds"
"""),
}


def ensure_image(client):
    """Import the base image unless an earlier run did."""
    try:
        image = client.images.get(IMAGE_NAME, wait="ready", timeout=600)
    except NotFoundError:  # the API answers a plain 404 here, not the SDK's ImageNotFoundError
        image = client.images.pull(IMAGE, name=IMAGE_NAME, builder_sandbox={"region": IMAGE_REGION}, cpu_arch="amd64",
                                   timeout=600)
    if image.status != "ready":
        raise SystemExit(f"Image {IMAGE_NAME} is {image.status}: {image.error}")

def main():
    sha = os.environ["GITHUB_SHA"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise SystemExit("Expected a full Git commit SHA")
    check = os.environ.get("DAYTONA_CHECK", "rust")
    if check not in CHECKS:
        raise SystemExit(f"Unknown check {check!r}; expected one of {', '.join(CHECKS)}")
    command_timeout, check_commands = CHECKS[check]
    print(f"Check: {check} (command timeout {command_timeout}s)", flush=True)

    client = Daytona(DaytonaConfig(api_key=os.environ["DAYTONA_API_KEY"])).v2
    ensure_image(client)
    name = f"duress-ci-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
    start = time.monotonic()
    sandbox = client.create(
        IMAGE_NAME,
        name=name,
        region=REGION,
        cpu_arch="amd64",
        # One core is 2 vCPUs. The limits equal the requests, so the size and the price are fixed.
        resources=Resources(cpu=2, cpu_max=2, memory_mib=8192, memory_max_mib=8192, disk_mib=10240, disk_max_mib=10240),
        # Deleted by the server when its lifetime ends, also if this job is cancelled. No idle limit: a long test can
        # look idle.
        lifecycle_policy={
            "timeout_seconds": (command_timeout // 60 + 5) * 60,
            "on_timeout": "delete",
            "idle_expiry_seconds": -1,
        },
        wait_seconds=120,
        create_timeout_seconds=120,
    )
    test_command = f"""
set -euo pipefail
export HOME="${{HOME:-/root}}"
cd "$(mktemp -d)"
echo "$(uname -m), $(nproc) CPUs"
git init -q
git remote add origin {REPO}
git fetch -q --depth=1 origin {sha}
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = {sha}
case "$(uname -m)" in
  x86_64) rustup_target=x86_64-unknown-linux-gnu; rustup_sha={RUSTUP_SHA256["x86_64-unknown-linux-gnu"]} ;;
  aarch64|arm64) rustup_target=aarch64-unknown-linux-gnu; rustup_sha={RUSTUP_SHA256["aarch64-unknown-linux-gnu"]} ;;
  *) echo "unsupported sandbox architecture: $(uname -m)" >&2; exit 1 ;;
esac
rustup_init="$(mktemp -d)/rustup-init" # the program looks at its own name
curl -fsSLo "$rustup_init" "https://static.rust-lang.org/rustup/archive/{RUSTUP}/$rustup_target/rustup-init"
echo "$rustup_sha  $rustup_init" | sha256sum -c -
chmod +x "$rustup_init"
"$rustup_init" -y --profile minimal --default-toolchain {RUST}
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 RUSTFLAGS='-D warnings'
{check_commands}
"""
    try:
        # create() also returns a sandbox that did not start in time.
        if sandbox.state != "started":
            raise SystemExit(f"Sandbox is {sandbox.state} after {time.monotonic() - start:.1f}s")
        print(f"Sandbox ready after {time.monotonic() - start:.1f}s", flush=True)
        result = sandbox.process.run(f"bash -c {shlex.quote(test_command)}", execution_timeout=command_timeout,
                                     timeout=command_timeout + 60)
        # Keep remote output from being interpreted as GitHub workflow commands.
        for line in result.output.splitlines():
            print("sandbox |", line)
        print(f"{check}: {result.reason}, exit code {result.exit_code}, after {time.monotonic() - start:.1f}s")
        # A command that was stopped or lost may have no exit code. That is a failure too.
        return result.exit_code if result.reason == "exited" and result.exit_code is not None else 1
    finally:
        client.delete(sandbox, timeout=60)

if __name__ == "__main__":
    raise SystemExit(main())
