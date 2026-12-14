"""Run one budgeted Rust test job on Daytona v0."""
import os
import re
import shlex
import time

from daytona import CreateSandboxFromImageParams, Daytona, DaytonaConfig, Resources


def main():
    sha = os.environ["GITHUB_SHA"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise SystemExit("Expected a full Git commit SHA")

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
            ttl_minutes=20,
        ),
        timeout=120,
    )
    print(f"Sandbox ready after {time.monotonic() - start:.1f}s", flush=True)
    test_command = f"""
set -euo pipefail
mkdir repo
cd repo
git init -q
git fetch -q --depth=1 https://github.com/dsidxavekko/duress-vault.git {sha}
git checkout -q --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = {sha}
curl -fsSLo rustup-init.sh https://sh.rustup.rs
sh rustup-init.sh -y --profile minimal --default-toolchain 1.100.1
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=4 RUSTFLAGS='-D warnings'
cargo test --locked --workspace --features duress-core/insecure-test-rng
cargo test --locked -p duress-core
"""
    try:
        result = sandbox.process.exec(f"bash -c {shlex.quote(test_command)}", timeout=900)
        # Keep remote output from being interpreted as GitHub workflow commands.
        for line in result.result.splitlines():
            print("sandbox |", line)
        print(f"Tests returned {result.exit_code} after {time.monotonic() - start:.1f}s")
        return result.exit_code
    finally:
        client.delete(sandbox, timeout=30, wait=True)


if __name__ == "__main__":
    raise SystemExit(main())
