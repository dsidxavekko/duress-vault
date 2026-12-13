# Validating a v1 integration and release

Use this guide with the source tree that includes [PR #37](https://github.com/dsidxavekko/duress-vault/pull/37).
The new checks and Swift example landed after the alpha.8 packages. **The vault format stays at v1.**
The example data is synthetic. The library is a pre-release awaiting an independent audit. Do not use real funds.

| What are you checking? | Start here | Evidence to keep |
| --- | --- | --- |
| A wallet integration | [Check the app](#check-the-app) | Commit, device, run ID and combined verdict |
| A change to the library | [Compare readers and writers](#compare-readers-and-writers) | Test results, affected writer and reader, API comparison |
| A change in latency | [Interpret performance results](#interpret-performance-results) | Baseline tag, host, toolchain and repeated measurements |
| A candidate package | [Rehearse a release](#rehearse-a-release) | Workflow run, package checksums, installation results and size report |
| A failed check | [Diagnose a failure](#diagnose-a-failure) | First failing step and the smallest reproducible case |

Run commands from the repository root unless a step says otherwise. Use a disposable test app and
test vaults. A successful unlock can rewrite a vault. Some scenarios deliberately erase a profile.

## Check the app

Start with [Getting started](GETTING-STARTED.md) for installing a package. For a source build, check
the tools on the host first. Choose the targets you build.

```bash
tools/duress doctor
tools/duress doctor --platform android --platform dart
tools/duress doctor --platform ios
```

The first command checks Python 3.10+, Rust and Cargo 1.89+, and Git. Platform options add checks.

| Option | Additional checks | If a check fails |
| --- | --- | --- |
| `android` | JDK 21+, Android SDK 36, NDK, cargo-ndk and three Rust targets | Check `JAVA_HOME`, `ANDROID_HOME` and any `ANDROID_NDK_HOME` override. Verify that the selected SDK contains `platforms/android-36/android.jar`. |
| `ios` | Xcode, device and simulator SDKs, three Apple Rust targets | Use a Mac with full Xcode. Check the selected developer directory and available simulator runtimes. |
| `dart` | Dart 3.10+ | Run `dart --version` in the same shell as the build. |
| `all` | All three groups | Choose narrower options on hosts that build only one platform. |

The doctor exits with 1 if a selected prerequisite fails. It does not install dependencies or
compile a project. See the [build environment](DEVELOPMENT.md#development-environment) for SDK versions.

### Collect integration evidence

1. Run a static scan. The bundled demo gives you a known command to try before substituting your app.
2. Run the PIN scenario and timing tests through the app's own unlock path. Save the output from that
   run. Check the test process exit status before accepting any partial log.
3. Require both device reports and the static scan together. Match the ID passed to the test process.
   Keep the original log private. Share the grouped report when reviewers only need the verdict.

```bash
python3 -I tools/duress-check/duress_check.py --strict --summary demo/flutter
```

For the combined command, set `APP` to the app source directory, `LOG` to its saved test output
and `RUN_ID` to the ID used when collecting it. The [checker guide](../tools/duress-check/README.md#one-report-for-all-three-parts)
shows how to generate both reports.

```bash
python3 -I tools/duress-check/duress_check.py --strict --all \
  --run-id "$RUN_ID" --device-report "$LOG" --format markdown "$APP" > integration.md
```

A static-only pass leaves device behavior untested. With `--all`, the scenario must compare persistent
state and the timing report must cover all four outcomes. Multiple reports are evaluated separately.
A failed run still fails the combined check even if another device passes.

For Swift, [IntegrationExample](IOS.md) exercises the file-backed session lifecycle. The packaged
[Swift consumer](../tests/consumers/ios/Tests/ConsumerTests/ConsumerTests.swift) performs a different
check. It links the downloaded package and calls a native function. Neither test runs the wallet's UI.

## Compare readers and writers

Pick a test that can answer the question under review. All use throwaway files or in-memory storage.

| Question | Command | Scope of a pass |
| --- | --- | --- |
| Can the current reader still edit a released file? | `cargo test --locked -p duress-core --test released_v1` | The shared fixture opens, settings remain isolated, edits survive reopening and the panic scenario has the expected result. |
| Which old writers produced this fixture? | `scripts/check-v1-writers.sh` | The eight local release tags from alpha.1 through alpha.8 reproduce identical bytes for one deterministic configuration. |
| Do the language bindings agree? | `scripts/interop-v1.sh` | Four writers × four readers give 16 passes on the macOS host. Each reader checks binary data and writer-specific settings. |
| Does the independent reader agree? | `python3 -I reference/python/check_vectors.py` | The Python reference matches the six v1 vectors. |
| Does a failed write leave the old state usable? | `cargo test --locked -p duress-core --test storage_faults` | Synthetic lock, read, full-storage and read-only failures exercise creation, retry, cached settings, persisted bytes and reopening. |
| What if a process exits between writes? | `cargo test --locked -p duress-core --test recovery` | Process interruption at selected boundaries is covered. Power loss and physical storage faults remain outside the test. |

The [fixture writer](../tests/compat/write_v1.rs) uses a deterministic test RNG and reduced costs.
Only use the script with trusted local release tags. It builds each writer in a temporary directory.
Keep the [frozen fixture](../tests/compat/v1.bin) unchanged when investigating a mismatch.
Check the first differing tag and the [compatibility notes](../CHANGELOG.md) before considering
a fixture change. A single configuration cannot establish compatibility for every historical KDF setting.

The [exchange script](../scripts/interop-v1.sh) regenerates host bindings. It needs Swift, Dart,
JDK 21 and the pinned Gradle distribution, which supplies the Kotlin compiler and desktop JNA.
A new copy per reader keeps one unlock from changing the next reader's input. All four callers use
the same Rust implementation. The independent Python vectors and device runs answer separate questions.

### Check the public API

```bash
cargo install cargo-semver-checks --version 0.52.0 --locked
scripts/check-api.sh
```

The [script](../scripts/check-api.sh) exports the pinned alpha.8 commit into a temporary directory.
A shallow clone may lack that commit. Check that the release history is available before interpreting
an archive error as an API change. Review any reported item in both `duress-core` and `duress-ffi`.
This compares default-feature Rust interfaces. It cannot establish mobile ABI compatibility, file
compatibility or equivalent runtime behavior.

The [validation record](DEVELOPMENT.md#v1-validation-record-2026-12-13) lists the observed
results and limitations for the first run. For recovery after a failed write, see the
[API recovery procedure](API.md#recovery-after-an-io-error). A failed call can leave a completed
replacement on disk.

## Interpret performance results

```bash
scripts/bench-v1.sh v0.1.0-alpha.8
```

The [benchmark](../crates/duress-core/examples/bench_v1.rs) measures creation, successful unlock and
settings changes with in-memory storage, a synthetic device secret, default creation settings and
zero minimum delay. Each release build runs the same harness. Each operation gets a warm-up and 11
samples. A settings sample averages 50 writes. The report takes the median of the three run medians
per build and compares the checkout with the baseline in microseconds.

A positive percentage means a longer operation. Review the absolute difference first. For example,
73 to 74 microseconds is about +1.4%. Repeat surprising results on the same idle host with the same
compiler before drawing conclusions. CI publishes the table in **Public API and v1 benchmarks**.
There is no speed threshold. The separate statistical timing suite compares outcomes, and the app
timing test includes UI and application work.

## Rehearse a release

Use **Actions → Release → Run workflow** on the branch containing the candidate. Keep one nonempty
`## Unreleased` section in the changelog for the rehearsal. Preview its notes locally without
creating a tag.

```bash
version="$(awk -F '"' '/^version = / {print $2; exit}' Cargo.toml)-dry-run"
python3 -I scripts/release_notes.py "v$version" dsidxavekko/duress-vault --preview "$(git rev-parse HEAD)"
```

| Step | Manual rehearsal | Version-tag push |
| --- | --- | --- |
| Notes | Unreleased section with links to the selected commit | Exactly one dated section for the tag |
| Previous workflow results | Prior CI lookup skipped | [Release gate](../scripts/release-gate.sh) checks CI, Mobile and Fuzz |
| Packages and consumers | Built and tested with the dry-run version | Built and tested with the tag version |
| Signing and publication | Skipped, even if the selected ref is a tag | Requires the publish job and release environment approval |

The [workflow](../.github/workflows/release.yml) produces separate artifacts for notes, distribution
files and the JSON size report. Inspect the same run's artifacts together. A successful rehearsal
does not authorize publication. Follow the [tagged release steps](DEVELOPMENT.md#release) separately.

### Check the distribution

Unpack the `release-dist` artifact into an empty `dist` directory. Leave the two inner ZIPs intact.
Use the verifier from the matching source revision. In particular, alpha.8 predates the required
Swift example. Set `version` to the filename version without a leading `v`.

```bash
python3 -I scripts/verify_release.py "$version" dist
python3 -I scripts/release_sizes.py dist --baseline tests/compat/sizes-alpha.8.json
python3 -I scripts/release_sizes.py dist > sizes.json
```

The directory must contain exactly the Android AAR, Swift ZIP, Dart ZIP and `SHA256SUMS`.
Keep notes, size reports and any attestation bundle outside it. Verification checks archive paths,
duplicate entries, CRCs, required nonempty members, platform slices and the outer and inner checksums.
For downloaded releases, follow the [installation guide](GETTING-STARTED.md) to verify provenance.

Use the [alpha.8 size baseline](../tests/compat/sizes-alpha.8.json) to distinguish compressed archive
growth from changes in individual libraries. The XCFramework total includes the slices listed
separately. Adding those rows together would double-count them. Record the compiler and target
before comparing two builds. The report flags increases above 10% per asset without blocking publication.
Packaging checks the base version in the Dart manifest and writes the full release version
into the staged copy. Verification compares that copy with the requested version.

### Test a clean installation

Only run consumers against trusted packages. Each command builds in a temporary directory.
Run the applicable commands on hosts with the corresponding tools installed.

```bash
scripts/test-package.sh android "dist/duress-android-$version.aar"
scripts/test-package.sh ios "dist/duress-ios-$version.zip"
scripts/test-package.sh dart "dist/duress-dart-$version.zip"
```

| Consumer | What it verifies | What still needs device testing |
| --- | --- | --- |
| [Android](../tests/consumers/android) | Builds a debug APK and checks for both Duress and JNA libraries in arm64-v8a, armeabi-v7a and x86_64. | The APK is inspected without launching it. Run the Android device suite for runtime behavior. |
| [Swift](../tests/consumers/ios) | Runs a native file-length assertion on an iPhone simulator. Set `SIMULATOR` to select a UDID. | Physical device behavior and the app's Keychain configuration. |
| [Dart](../tests/consumers/dart) | Resolves the local package, runs the native-assets hook and checks file length on the current host. CI uses Linux and macOS. | The Flutter app's Android and iOS paths. |

## Diagnose a failure

| Symptom | Next check |
| --- | --- |
| A single writer row fails | Check the first writer failure and the original file before investigating all readers. |
| One reader fails across writers | Regenerate that binding and verify the host library and toolchain used by that reader. |
| `NOT RUN` or a missing device report | Confirm both tests completed in this run and that the saved log contains both report lines with the expected run ID. |
| Flutter reports `Service connection disposed` while loading a test | Inspect the preceding emulator and test-runner logs. A test that never loaded has no timing verdict. Repeat the affected job and retain the original failure. |
| A checksum or archive check fails | Start with a fresh directory and one run's artifacts. Compare the version and member names. Never rewrite a manifest just to make a downloaded package pass. |
| A package verifies but the consumer fails | Check the first compiler, linker or native-loader error on the affected platform. Confirm the selected SDK, runtime and architecture. |
| The release gate cannot find a completed run | Check the exact commit and workflow. The gate can walk back over documentation-only commits. A code change needs its own successful run. |

For a useful handoff, record the commit, baseline, OS and architecture, tool versions, exact command,
exit status, first failing step and links to the relevant runs. Keep raw device logs and app-specific
data out of public reports.
