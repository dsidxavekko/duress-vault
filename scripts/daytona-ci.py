"""Run one budgeted Linux check on Daytona v0.

The check is picked from a fixed list (``DAYTONA_CHECK``); each one has its own command timeout, and the
sandbox TTL is set a few minutes above it, so a run's maximum cost is known before it starts.
"""
import os
import re
import shlex
import time

from daytona import CreateSandboxFromImageParams, Daytona, DaytonaConfig, Resources

REPO = "https://github.com/dsidxavekko/duress-vault.git"
RUST = "1.100.1"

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
for n in 1 2 3 4 5 6 7 8 9 10; do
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


def main():
    sha = os.environ["GITHUB_SHA"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise SystemExit("Expected a full Git commit SHA")
    check = os.environ.get("DAYTONA_CHECK", "rust")
    if check not in CHECKS:
        raise SystemExit(f"Unknown check {check!r}; expected one of {', '.join(CHECKS)}")
    command_timeout, check_commands = CHECKS[check]
    print(f"Check: {check} (command timeout {command_timeout}s)", flush=True)

    client = Daytona(DaytonaConfig(
        api_key=os.environ["DAYTONA_API_KEY"],
        api_url="https://app.daytona.io/api",
    ))
    name = f"duress-ci-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
    start = time.monotonic()
    sandbox = client.create(
        CreateSandboxFromImageParams(
            name=name,
            target="eu",
            image="daytonaio/sandbox:0.11.0",
            resources=Resources(cpu=4, memory=8, disk=10),
            public=False,
            ephemeral=True,
            auto_stop_interval=0,
            ttl_minutes=command_timeout // 60 + 5,
        ),
        timeout=120,
    )
    print(f"Sandbox ready after {time.monotonic() - start:.1f}s", flush=True)
    test_command = f"""
set -euo pipefail
mkdir repo
cd repo
git init -q
git remote add origin {REPO}
git fetch -q --depth=1 origin {sha}
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = {sha}
curl -fsSLo /tmp/rustup-init.sh https://sh.rustup.rs
sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain {RUST}
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 RUSTFLAGS='-D warnings'
{check_commands}
"""
    try:
        result = sandbox.process.exec(f"bash -c {shlex.quote(test_command)}", timeout=command_timeout)
        # Keep remote output from being interpreted as GitHub workflow commands.
        for line in result.result.splitlines():
            print("sandbox |", line)
        print(f"{check} returned {result.exit_code} after {time.monotonic() - start:.1f}s")
        return result.exit_code
    finally:
        client.delete(sandbox, timeout=30, wait=True)


if __name__ == "__main__":
    raise SystemExit(main())
