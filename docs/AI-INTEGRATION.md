# Start with an AI assistant

[← All documentation](README.md)

> **For:** anyone who works with a coding agent. **You get:** a first conversation, a demo run and a prompt for
> integrating the library into an existing app.

Open the folder containing `Cargo.toml`, `AGENTS.md` and `demo/` in your coding agent. Ask
**“What do I do here?”** in your own language. You can also start with a specific goal below.
Many agents read [the instructions](../AGENTS.md) on their own; give the others the file path.

**Use a disposable test app and synthetic data.** The library is a pre-release and has
not been independently audited. Never paste a PIN, seed phrase, private key, wallet file or raw device log
into a chat. Some integration tests deliberately erase a test profile.

| Your goal | What to ask | First useful result |
| --- | --- | --- |
| Understand the project | “Explain what I cloned and check the demo source. Don't edit anything.” | A short explanation and a real scan result, or the missing prerequisite. |
| See it running | “Help me run the demo on an Android emulator.” | A tool check and a device choice before the build. |
| Use it in an app | “I have a Flutter app next to this checkout. Plan the integration first.” | A plan tied to files in the app, with open product decisions. |
| Develop the library | “Run the core tests and show me where the Rust API lives.” | Core test results and a map of the relevant code. |

## First five minutes

From the repository root, use Python 3.10 or later. These examples use Bash. On Windows,
use a shell with the required tools and substitute `py -3` for `python3` if needed.

```bash
python3 --version
python3 -I tools/duress-check/duress_check.py --strict --summary demo/flutter
```

The second command reads the bundled demo source. A clean checkout at `5e1948c` gave
`PASS | 13 files | 0 error(s), 0 warning(s)`. The file count can change. If the command
reports zero files, check the directory. Exit 1 means the check failed. Exit 2 means the
invocation or input needs attention. Share the grouped result and keep detailed output local.

A pass here covers the demo source only. Choose one path below. You do not need a mobile
toolchain to continue reading the code or to run the core Rust tests.

## Run the demo

Ask the assistant to check your host OS, selected platform and available tools. For a first
run, choose one emulator or simulator without real wallet data. Building from this checkout
requires Rust and the platform build tools. Flutter must be installed separately from the
Dart version check. See the [build environment](DEVELOPMENT.md#development-environment).

**1. Check one platform.** Use the Android or iOS block. Stop if a check fails. Follow
the relevant hint and run the same check again.

Android:

```bash
tools/duress doctor --platform android --platform dart
```

iOS on macOS with full Xcode:

```bash
tools/duress doctor --platform ios --platform dart
```

**2. Choose a device.** Start the emulator or simulator, run the commands below and set
`DEVICE` to the identifier from the output. For example, `export DEVICE=emulator-5554`
works only if that identifier is listed. Keep using the same shell.

```bash
flutter doctor
flutter devices
```

**3. Build and launch.** Set `TARGET` to `android` or `ios`, for example
`export TARGET=android`. The first build may download dependencies. The build scripts stage
the native libraries. Generating Dart bindings supplies the Dart API the demo imports.

```bash
(
  set -e
  : "${DEVICE:?Set DEVICE to an ID from flutter devices}"
  case "${TARGET:-}" in
    android) scripts/build-android.sh ;;
    ios) scripts/build-ios.sh ;;
    *) echo "Set TARGET to android or ios" >&2; exit 2 ;;
  esac
  LANGUAGES=dart scripts/gen-bindings.sh
  cd demo/flutter
  flutter pub get
  flutter run -d "$DEVICE"
)
```

**4. Check the result.** On a fresh test installation, follow the
[demo walkthrough](../demo/flutter/README.md#what-it-shows). Use its test profiles, lock
and reopen the app and confirm that the selected profile appears. If you see an existing
installation, use a fresh test device instead of clearing its data. Stop the interactive
run before starting automated tests. The [combined demo example](../tools/duress-check/README.md#one-report-for-all-three-parts)
runs destructive scenarios on disposable fixtures.

## Integrate an existing app

Give the assistant access to the application source and a separate duress-vault checkout.
If you opened only the library, open the app project and point the assistant to the library
by its absolute path. Keep application changes in the app repository. No need to install
a skill or replace the app's own instructions.

### Copy this prompt

Replace the two paths. Leave the platform unspecified if you want the assistant to identify it.

```text
Help me integrate duress-vault v1 into a disposable development build of my app.
The app is at /absolute/path/to/app and the library is at /absolute/path/to/duress-vault.
Read the app's project instructions and the library's docs/AGENTS.md and docs/AI-INTEGRATION.md.
Start with a read-only survey. Confirm both repository roots and revisions. Identify the
target platform, existing app tests and the interfaces for unlock, lock and persistence.
Run the grouped baseline scan against the app. Keep source excerpts and logs local.
Give me a short plan with actual file paths, the first build command, tests for each step
and the product decisions that need my input. Reuse decisions I have already made.
Wait for my approval of that plan before editing. Use synthetic fixtures only.
Do not enable panic, automatic deletion or migration of existing users by default.
After approval, implement one tested step at a time. Preserve existing edits. Report the
commands, observed results, remaining gaps and files changed. Do not publish or ship.
```

### Record the baseline

Set `LIB` and `APP` to absolute directories. For a monorepo, point `APP` at the application
source that includes the platform projects you want checked. Use the same scope before and
after implementation. Run the app's normal tests separately and record any existing failures.

For example, with sibling checkouts named `duress-vault` and `my-app`, run the following
from the library root before the baseline command. Replace `my-app` with your folder name.

```bash
export LIB="$PWD"
export APP="$PWD/../my-app"
```

```bash
(
  set -e
  : "${LIB:?Set LIB to the library checkout}"
  : "${APP:?Set APP to the application directory}"
  git -C "$LIB" rev-parse --show-toplevel HEAD
  git -C "$APP" rev-parse --show-toplevel HEAD
  git -C "$APP" status --short
  python3 -I "$LIB/tools/duress-check/duress_check.py" --strict --summary "$APP"
)
```

If the result describes the bundled demo when you meant to check your app, correct `APP`
before proceeding. A missing app checkout is enough reason to stop the app survey. You
can still run the demo. Do not invent file names or claim a result for a missing project.

### Review the proposed plan

Ask for a table with one row per change. A useful row gives the actual file and symbol,
what the app does today, what changes, the test command and the expected observation.
For example, the library's demo declares its local dependency in
[pubspec.yaml](../demo/flutter/pubspec.yaml) and tests the UI in
[duress_flow_test.dart](../demo/flutter/integration_test/duress_flow_test.dart).
The assistant should find the equivalent files in your app.

Resolve only the decisions that apply to your project. Reuse the [wallet decision
checklist](AGENTS.md#stop-and-ask-the-human). For a prototype, start with new synthetic profiles. Decide separately
how to handle existing users, the management screen, biometric unlock, background work, backups, anything the seed
does not restore and any destructive operation. If an issue remains undecided, record the affected feature as out of
scope for this build.

### Select the appropriate package

Choose a reviewed version and record the tag, artifact and revision of the tools. Follow
[installation and provenance checks](GETTING-STARTED.md#3-install). The tools on the main
branch can be newer than a release. Releases before alpha.9 predate several checks described here.

| Target | Integration in the app | First check |
| --- | --- | --- |
| Android | [AAR and JNA](ANDROID.md#1-add-the-library), then connect the existing Kotlin interface. | Build the app's debug variant. Exercise the release variant with shrinking when supported. |
| iOS | Add the unpacked local Swift package and import `Duress`. | Run [the Swift example](IOS.md#run-the-example) in the source checkout, then an app-level test in the selected scheme. |
| Flutter | Add the released Dart package as a path dependency. Keep platform setup in the Android and iOS hosts. | Run `flutter pub get` and the app's tests, then build each requested target. |

A packaged dependency does not require rebuilding the library from Rust. For a source build,
use the selected platform steps above. Follow [Getting started](GETTING-STARTED.md#4-step-by-step)
for API calls and [the API reference](API.md#errors) for errors.

### Implement and verify one change at a time

| Step | Work for the assistant | Evidence before moving on |
| --- | --- | --- |
| 1. Dependency | Add the chosen package using the app's build conventions. Keep existing verification rules. | The target app builds with the native library present. |
| 2. Provisioning | Connect the platform's device secret and storage through the app's existing abstraction. Follow the [integration checklist](INTEGRATION.md). | A new disposable installation opens, locks and reopens after a restart. |
| 3. Session | Route explicit submission through the app's unlock interface, keep blocking calls off the UI thread, lock in the background and after an idle time, and wipe the session when locked. | App tests cover successful unlock, rejected input, lock (also by leaving the app) and restart. |
| 4. Persistence | Connect settings and approved per-profile data. Preserve existing user data. | Fixture tests cover writes, reopening, interrupted work and the app's recovery UI. |
| 5. Product behavior | Implement only the agreed features. Test each through the app's UI. | The owner can review the flows and any exclusions. |
| 6. Review | Repeat the baseline command and run app tests on each supported target. | Record exact revisions, build variants, devices, results and any checks still missing. |

A failed write may already have taken effect. Follow [I/O recovery](API.md#recovery-after-an-io-error)
before retrying. The synthetic same-session retry test in the library does not authorize an
automatic retry in the app. Never reset a user's vault to make a test pass.

### Collect app evidence

Use the [Flutter reports](../tools/duress-check/README.md#one-report-for-all-three-parts)
or [Kotlin instrumentation](ANDROID.md#scripted-checks-in-instrumented-tests) for an app that
implements the corresponding scenarios. Run them only against isolated synthetic data.
For native Swift, report the actual XCTest coverage separately. The source example alone
does not supply both device reports.

When the application's own tests have **succeeded**, set `LOG` to their saved output and
`RUN_ID` to the identifier used by those tests. Use the same `APP` and `LIB` as before.

```bash
python3 -I "${LIB:?Set LIB}/tools/duress-check/duress_check.py" \
  --strict --all --run-id "${RUN_ID:?Set the original run ID}" \
  --device-report "${LOG:?Set the app test log path}" --summary "${APP:?Set APP}"
```

If a required report is missing, record `NOT RUN` and explain why. If a capability is outside
the agreed scope, document that limitation. Do not enable a destructive feature just to fill
a report, substitute the demo log or remove checks to obtain a pass.

### Ask for a handoff

```text
Summarize what changed in my app and what remains open. For each target, give the app
revision, dependency version, build variant, device or simulator, command, exit status
and observed result. Distinguish source checks, app tests and device runs. List skipped
checks and the reason. Keep secrets and raw logs out of the report. Give me the next
action I can verify and identify any product decisions that still need review.
```

A useful incomplete result might say “Android debug built. The app tests passed. Device
timing was not run because no emulator was available. Next, start the test emulator and
collect both reports.” Human review and an independent audit remain necessary before using
the library with real funds.

## Work on the Rust library

From the clone root, check the host and then run the default core tests.

```bash
tools/duress doctor && cargo test --locked -p duress-core
```

Start at [the public API](../crates/duress-core/src/lib.rs) and
[the core tests](../crates/duress-core/tests). Use [Development](DEVELOPMENT.md) for the
workspace, other feature sets and statistical tests. Record ignored tests separately.
