# Development

How the library works in brief, how to build and test everything, device measurements, bugs found so far and
known limitations. The format and its decisions are in [SPEC.md](SPEC.md); where the project is going is in
[ROADMAP.md](ROADMAP.md).

## How it works (one paragraph)

The vault file always has the same size (16,637 bytes) and holds 4 slots of 4 KB. Empty slots are random bytes,
indistinguishable from occupied ones. Every PIN attempt: write the attempt counter → one Argon2id → try all 4 slots
→ depending on what opened (real / decoy / panic), show the profile; panic wipes the real slot in the same write.
Every attempt takes at least 750 ms, and the file is fully re-encrypted on every write. The session does not tell
the application which profile is open; management is only possible through `open_admin` with the real PIN.
Details: `docs/SPEC.md`.

## Tests

| Suite | What it checks | Count |
| --- | --- | --- |
| `crates/duress-core/tests/vault.rs` | Vault behaviour: PINs, panic, counter, tampering, timing, sizes | 26 |
| `crates/duress-core/tests/timing.rs` | Unlock time does not reveal the outcome: 60 timed unlocks per outcome on fresh vaults, Welch's t between every pair below 4.5 with padding; without padding the test must see the wrong-PIN difference (one file write instead of two). The slowest 10 % of each pair is cropped first, as in dudect, so stalls on shared CI runners do not hide a constant leak (checked on synthetic data). The two measurements are ignored by default; CI runs them | 3 |
| `crates/duress-core/tests/locking.rs` | Cross-process lock: two vaults on one file count every attempt; another process is blocked; the lock file is neutral (both lock tests fail with the lock removed) | 3 |
| `tests/python/test_duress_check.py` | Integration checker: a clean app passes; planted leaks in Dart, Kotlin, Swift, manifests and layouts are reported by the right rule at the right line; comments, strings and escapes; ignores; CLI and JSON; device reports joined with the scan (missing parts with and without `--all`, failing runs, reports that claim a pass they do not have, warnings with `--strict`, unreadable lines, NaN/Infinity). Checked with mutants (each planted checker bug fails a test) | 36 |
| `crates/duress-core/tests/model.rs` | 256 random sequences of up to 40 actions against a reference model | 1 (property) |
| `crates/duress-core/src/format.rs` | Slot and header parsing on random and corrupted data | 5 |
| `crates/duress-core/tests/vectors.rs` | Test vectors; with `insecure-test-rng`, byte-for-byte regeneration | 1–2 |
| `crates/duress-core/tests/bip85.rs` | Official BIP-85 test vectors, Coldcard indexes | 4 |
| `tests/python/test_bindings.py` | Python bindings | 7 |
| `tests/python/test_interop.py` | Files between the Python reference and Rust, both ways; the attempt counter saturates at 2³²−1 on both sides | 3 |
| `reference/python/check_vectors.py` | Independent reader against the test vectors + RFC vectors for the primitives | 4 vectors |
| `dart/duress/test/duress_test.dart` | Dart bindings, including storage implemented in Dart | 8 |
| `ios/Tests/DuressTests/DuressTests.swift` | iOS build on the simulator via Swift: PINs, panic, management, Secure Enclave, Argon2id timing (Keychain test skipped without a host app) | 7 |
| `dart/duress/test/pin_scenario_test.dart` | PIN scenario against a fake app: a correct integration passes (15 checks, 13 without state); six planted bugs each fail exactly the expected checks; lock only after an open screen; no PIN in logs or details. Checked with mutants. Also the report line (JSON, no PINs) | 23 |
| `dart/duress/test/timing_check_test.dart` | Timing harness with a fake clock: Welch's t against a hand-computed value, cropping of stalled samples before it (as in timing.rs; a leak hidden by stalls fails, equal samples with stalls pass), medians, a planted +8 ms leak fails, reset and PIN entry are not timed, shuffled and reproducible order, argument errors. Checked with mutants. Also the report line (medians, pairs, no raw samples); constant samples with different means fail | 35 |
| `demo/flutter/integration_test/unlock_timing_test.dart` | App-level timing through the demo's UI: 30 attempts per outcome, every pair below 4.5 (Android and iOS) | 1 |
| `demo/flutter/integration_test/duress_flow_test.dart` | End to end through the UI: setup (a 4-digit PIN refused), the PIN scenario (15 checks), no access without the device secret (Android and iOS); on iOS the vault directory is still excluded from backup after all the writes | 1 |
| `fuzz/fuzz_targets/` | libFuzzer on nightly: `decode_slot`, `parse_inner` (no panics, round-trips), `vault_ops` (crafted files + action sequences: no panics, fixed file size, profile ids in range) | 3 targets |
| `android/duress/src/androidTest/.../DuressInstrumentedTest.kt` | Android build via Kotlin: PINs, panic, management, Keystore device secret, Argon2id timing and benchmark | 7 |

App-level timing (demo, 30 attempts per outcome, default 750 ms padding and 64 MiB Argon2id): Android emulator medians
798.4–799.4 ms, largest |t| = 1.46; iOS simulator 776.7–781.1 ms, largest |t| = 2.76. With a planted 25 ms delay
before "Wrong PIN" is shown, the Android run fails with |t| = 15.5–17.4 against every other outcome.

Library timing (local run, macOS, 120 ms padding): medians 123.5–124.4 ms for all four outcomes, largest |t| = 1.14.
Without padding: real/duress/panic ≈ 18.0 ms, wrong PIN 10.5 ms, |t| ≈ 24. With padding skipped only for a wrong PIN
(planted bug) the test fails with |t| = 251.

The model test was checked with "mutants": deliberately introduced bugs (panic does not wipe; stale wipe targets)
are caught. So was `vault_ops`: a planted bug in the panic unlock path is found, and so is one in `Admin::remove`
that fires only after adding two decoys and a panic PIN that wipes one of them, then removing that decoy. The
second needed the seeded RNG and id-aware operations (`known` ids in `vault_ops.rs`); with OS randomness the
fuzzer could not predict which slot a new profile lands in. First local runs: `decode_slot` 4.3 M, `parse_inner` 1.4 M,
`vault_ops` 0.4 M executions without findings.

## How to run everything

CI runs the same commands on every push and pull request (`.github/workflows`): `ci.yml` (Rust, Python, Dart),
`mobile.yml` (Kotlin tests and the Flutter demo e2e on an Android emulator; Swift tests and the demo e2e on an iOS
simulator; Flutter pinned to 3.50.1) and `fuzz.yml`. Commits that change only documentation (`*.md`, `docs/`, licences) skip
these workflows. The required iOS checks (`ios.yml`, called from `mobile.yml`) run on Intel
(`macos-15-intel`): GitHub often has no macOS arm64 runner free, and a job that never starts fails the whole
workflow, even with `continue-on-error`. The same checks on Apple Silicon run separately and optionally
(`ios-arm64.yml`, on pushes and daily). Intel runners are supported by GitHub until August 2027. The Intel job
runs only the Swift tests: Flutter is dropping Intel Macs and the demo took ~30 minutes there. The iOS demo end to
end runs on Apple Silicon daily and on manual runs (`gh workflow run ios-arm64.yml`, e.g. before a release); the
Android demo runs on every push. Both demo jobs get one retry with a 15-minute limit per attempt, because Flutter
sometimes loses the app's VM service on CI machines (`ios.yml`; `scripts/ci-android-demo.sh` for Android); a real
test failure fails both attempts.

```bash
cargo test --workspace --features duress-core/insecure-test-rng
```

```bash
scripts/gen-bindings.sh
```

```bash
python3 tests/python/test_bindings.py && python3 tests/python/test_interop.py
```

```bash
python3 -I reference/python/check_vectors.py
```

```bash
cd dart/duress && dart pub get && dart test
```

Android (needs JDK 21, Android SDK/NDK, `cargo-ndk`; see "Development environment"):

```bash
scripts/build-android.sh
```

```bash
emulator -avd duress_test -no-window -no-audio -no-boot-anim &
```

```bash
cd android && ./gradlew :duress:connectedDebugAndroidTest
```

iOS (needs Xcode):

```bash
scripts/build-ios.sh
```

```bash
cd ios && xcodebuild test -scheme Duress -destination 'platform=iOS Simulator,name=iPhone 18 Pro' -derivedDataPath DerivedData
```

Flutter demo (after `scripts/build-android.sh`, `scripts/build-ios.sh`, `LANGUAGES=dart scripts/gen-bindings.sh`):

```bash
cd demo/flutter && flutter test integration_test -d <device-id>
```

Integration checker (static scan of an app; exit code 1 on errors):

```bash
python3 tools/duress-check/duress_check.py demo/flutter
```

All three parts of the checker, one verdict (the device output from the demo's end-to-end tests):

```bash
cd demo/flutter && flutter test integration_test -d <device-id> 2>&1 | tee device.log
```

```bash
python3 tools/duress-check/duress_check.py --strict --all --device-report demo/flutter/device.log demo/flutter
```

```bash
python3 tests/python/test_duress_check.py
```

App-level timing test of the demo (about two minutes; more samples with `--dart-define=TIMING_SAMPLES=60`):

```bash
cd demo/flutter && flutter test integration_test/unlock_timing_test.dart -d <device-id>
```

Fuzzing (nightly Rust, `cargo install cargo-fuzz`):

```bash
cd fuzz && cargo +nightly fuzz run vault_ops -- -max_total_time=600
```

Release (only the maintainer; the tag version must start with the crate version in `Cargo.toml`):

```bash
git tag -a v0.1.0-alpha.5 -m "duress-vault 0.1.0-alpha.5" && git push origin v0.1.0-alpha.5
```

The `Release` workflow first checks that `CI`, `Mobile` and `Fuzz` passed on the tagged commit, or on its newest
ancestor they ran on when only documentation changed since (`scripts/release-gate.sh`; run it locally before tagging), then
builds and publishes the pre-release. To check packaging locally, stage the pieces as
described at the top of `scripts/package-release.sh` and run it.

Regenerate the test vectors (only after a deliberate format change):

```bash
cargo run -p duress-core --example gen_vectors --features insecure-test-rng
```

## Decisions

All specification decisions with their reasoning are in `docs/SPEC.md` §10: no separate wipe PIN in v1; after N
failures only an optional wipe (off by default) and PINs of at least 6 digits; format migration is full only in
`open_admin`, otherwise per slot. Confirmed by measurements: 4 slots × 4096 bytes, Argon2id 64 MiB / t=3 / p=1, at
least 750 ms per attempt.

Technical decisions that do not change the specification:

| Decision | Why | Where to change |
| --- | --- | --- |
| Profile ids are `u32` across FFI | UniFFI turns `Vec<u8>` into bytes | `crates/duress-ffi` |
| UniFFI pinned to `=0.31.2` | uniffi-dart supports only this version; upgrade both together | `crates/duress-ffi/Cargo.toml` |
| Property tests (proptest) on stable, plus `cargo-fuzz` on nightly | Property tests run everywhere; the fuzzer reaches below the outer seal through the `fuzzing` feature (hidden hooks, not a public API) and uses the seeded test RNG so runs are reproducible | `crates/duress-core/src/lib.rs`, `fuzz/` |

## Device measurements

Test `kdfBenchmark` (`android/`): a full unlock with Argon2id t=3, p=1, median of 3 runs. The minimum attempt time
(750 ms) is not included. Results are logged in logcat under the `DuressBench` tag.

| Device | Android | 16 MiB | 32 MiB | 64 MiB (default) | 128 MiB | Library tests | Demo (e2e) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Google Pixel 10 Pro | 17 | 35 ms | 75 ms | 161 ms | 341 ms | 7/7 | ✓ |
| Xiaomi Redmi Note 11 (Snapdragon 680) | 16 | 92 ms | 183 ms | 369 ms | 747 ms | 7/7 | ✓ |
| Xiaomi Redmi Note 12 (Snapdragon 685) | 15 | 121 ms | 237 ms | 368 ms | 713 ms | 7/7 | skipped¹ |
| Nothing Phone 2a Plus (MediaTek MT6886, no StrongBox) | 16 | 39 ms | 78 ms | 161 ms | 328 ms | 7/7 | ✓ |
| Emulator (on a Mac, for comparison) | 16 | | | 68 ms | | 6/6 | ✓ |

The Android Keystore device secret works on every phone (`keystoreDeviceSecretBindsTheFile`), including the
Nothing Phone, which has no StrongBox, so the key falls back to the TEE-backed Keystore as intended. On the Redmi Note 12
the spread between runs is noticeably larger (32 MiB: 207–500 ms) — likely aggressive CPU frequency management in
HyperOS.

¹ Without signing in to a Mi account, HyperOS does not allow enabling "Install via USB", so `adb install` and
`connectedAndroidTest` fail (`INSTALL_FAILED_USER_RESTRICTED`; without "USB debugging (Security settings)" the
grant-permissions flag is refused as well). Workaround: build `:duress:assembleDebugAndroidTest`, put the APK in
`/sdcard/Download` (`adb push`), install it from the phone's file manager, then run the tests with
`adb shell am instrument -w -r io.duress.test/androidx.test.runner.AndroidJUnitRunner`. The demo e2e test cannot run
this way (it installs the app itself). Running it as an on-device instrumentation (`demo/flutter/android`,
`MainActivityTest`; works on the emulator) also failed: HyperOS blocks input injection over adb (`INJECT_EVENTS`) and
does not let the test start the demo activity (`MIUILOG- Permission Denied Activity`, `Abort background activity
starts`) even with the "display pop-up windows while running in the background" permission. So the demo e2e test
was skipped on that phone.

## Bugs found and fixed

- **KDF parameters from the header** (`ff4e59f`): `8 * p_cost` overflowed (a panic in debug builds) and there were no
  upper bounds — without a device secret anyone could plant a file that forces gigabytes of allocation. Found by a
  property test.
- **The Dart build hook deleted the package's libraries** (found while testing on the Pixel). The hook registered the
  file in `dart/duress/native/` itself as the asset. Flutter's build system deletes "stale" outputs of the previous
  build, so after a full APK (3 ABIs) followed by an arm64-only build it deleted the armv7 and x86_64 `.so` files from
  the package itself; changing the hook deleted all of them. Reproduced in a control run (old hook: 3 → 1 file). The
  hook now copies the library into its own `outputDirectory` and registers the copy; two full release → debug →
  arm64 cycles lost nothing. Lesson for wallets: a build hook must never hand out the package's source files as
  assets. Switching from the old hook to the new one deletes the source files once per platform and build mode
  (they were recorded as a "previous output"): after upgrading the hook, rerun `scripts/build-android.sh`,
  `scripts/build-ios.sh` and `LANGUAGES=dart scripts/gen-bindings.sh`. After that it is stable (checked on Android
  and iOS).

- **Lost updates between vault instances** (found while reviewing limitations). Locking was a mutex inside one
  `Vault`, so two `Vault`s on the same file — two processes, or two Flutter isolates as in the demo, which opens the
  vault inside `Isolate.run` — could interleave read–change–write and drop counted failed attempts, delaying or
  preventing auto-wipe. `FileStorage` now locks `<name>.lock` for every operation; `tests/locking.rs` shows the
  lost updates without it.

- **Universal iOS simulator builds failed** (found while trying to speed up the iOS demo job in CI). `flutter build
  ios --simulator` builds for arm64 and x86_64, but only an arm64 simulator library existed, so the build hook
  failed ("built for arm64, but the target architecture is x64") — and so would any wallet developer on an Intel
  Mac. Now built for both, since `v0.1.0-alpha.2`; `v0.1.0-alpha.1` has the arm64-only simulator library.

- **A backup flag on the vault file does not last** (found while making the demo pass the static scan). The library
  replaces the vault file by rename on every write, so `isExcludedFromBackup` set on the file on iOS is gone after
  the first unlock, and the old INTEGRATION.md advice ("`isExcludedFromBackup` for the vault") did not work. The
  demo now keeps the vault in its own directory and excludes the directory; the iOS e2e test checks the flag after
  the PIN scenario (it fails when the exclusion is removed). INTEGRATION.md §4 now says to exclude the directory.

- **External code review (2026-12-02)**, seven findings, all confirmed and fixed:
  - *Dart FFI leaked native memory.* The uniffi-dart `v0.2.1` generator never freed the scratch memory used to pass
    values to Rust (so copies of PINs stayed on the native heap) nor the Rust buffers holding results and errors,
    and returned byte arrays as views into that Rust memory. Fixed upstream after the tag (uniffi-dart #164, #165,
    #180, #182); `duress-dart-gen` now pins main at `9e212d1`, which also brings fixed-width handles on 32-bit
    targets (#190, relevant to `armeabi-v7a`). The generator now also writes `lib/src/uniffi_runtime.dart`; the
    release workflow ships it. Freed memory is still not zeroised (see limitations).
  - *Welch's t was 0 for constant samples with different means* (`timing_check.dart`, `tests/timing.rs`), so two
    completely separated outcomes passed. Now ±infinity, written as ±1e9 in the JSON report.
  - *The combined checker took `NaN` as a passing t* (`NaN >= 4.5` is false). It now rejects `NaN`/`Infinity` and
    any non-finite number as an unreadable report.
  - *The Python reference overflowed the attempt counter at 2³²−1* where Rust saturates; SPEC §5 step 2 now says
    "saturating".
  - *Demo*: an error getting the device secret left a spinner forever, and a failed vault creation left the Create
    button disabled; both now show the error and allow a retry.
  - Two Python tests left files open (`ResourceWarning`).

## Known limitations

- iPhone is not tested; iOS only on the simulator (iOS 27.2, locally and in CI).
- On the Redmi Note 12 (HyperOS without a Mi account) the demo e2e test does not run — see "Device measurements".
- Device secret: StrongBox on a real phone was not checked separately (on the Pixel the key is created with it if
  available); the iOS variant without a Secure Enclave (Keychain) was not tested on a device.
- Bytes leaving Rust for Kotlin/Swift/Python/Dart are not zeroised.
- Cross-process locking covers `FileStorage` only (lock file `<name>.lock`); storage provided by the app
  (`VaultStorage` in the bindings) must serialise writers itself.
- uniffi-dart is marked "experimental".
- The PIN scenario's state snapshot must leave out files the system writes on its own schedule (AndroidX
  ProfileInstaller's `files/profileInstalled` appears a few seconds after the first launch and failed the first
  run); the demo skips it by name.
- `flutter test` runs of the demo cannot share the project directory: two at once (e.g. Android and iOS in
  parallel) break each other's build (`build/test/listener_0.dart`). Run them one after another.
- The demo sets `FLAG_SECURE`, so screenshots of it over adb are black; to retake `docs/demo` screenshots on
  Android, remove the flag in a local build (iOS simulator screenshots are not affected).
- No external audit.

## Development environment

- Rust stable via rustup (`~/.cargo`); run `source ~/.cargo/env` first. Minimum supported Rust: 1.89 (`File::lock`)
  (`rust-version` in `Cargo.toml`, checked in CI). Formatting: `cargo fmt` with `rustfmt.toml` (width 120).
- Dart 3.14 via Homebrew (`dart-lang/dart`).
- Python 3, no third-party packages.
- JDK: OpenJDK 21 from Homebrew, `/opt/homebrew/opt/openjdk@21` (`/usr/bin/java` on macOS is a stub; set
  `JAVA_HOME`).
- Android SDK: `/opt/homebrew/share/android-commandlinetools` (Homebrew), NDK r30 (`ndk/30.0.16248370`),
  `cargo-ndk` 4.1.2, Rust targets `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`.
- Test emulator: AVD `duress_test` (Android 16, arm64).
- Gradle 9.9.2 (wrapper in `android/`), Android Gradle Plugin 9.5.3, JNA 5.19.1.
- Flutter 3.50.1 via Homebrew (`/opt/homebrew/share/flutter`). Material comes from the `material_ui` package. For
  Android, Flutter needs `JAVA_HOME=/opt/homebrew/opt/openjdk@21` and `ANDROID_HOME`.
- Xcode 27.2, iOS SDK 27.2, iPhone simulators; Rust targets `aarch64-apple-ios`, `aarch64-apple-ios-sim`.

## Repository

- Public repository: https://github.com/dsidxavekko/duress-vault (branch `main`). License: MIT OR Apache-2.0
  (`LICENSE-MIT`, `LICENSE-APACHE`).
- Generated bindings and built libraries are not committed: `bindings/`, `dart/duress/lib/src/` (`duress_ffi.dart`, `uniffi_runtime.dart`),
  `dart/duress/native/` (recreated by `scripts/gen-bindings.sh`, `scripts/build-android.sh`, `scripts/build-ios.sh`),
  `android/duress/src/main/kotlin/uniffi/`, `android/duress/src/main/jniLibs/` (`scripts/build-android.sh`),
  `ios/DuressFFI.xcframework`, `ios/Sources/Duress/duress_ffi.swift` (`scripts/build-ios.sh`).
- Contribution rules for AI assistants: `CLAUDE.md`.
