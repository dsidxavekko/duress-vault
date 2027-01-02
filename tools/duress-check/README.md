# duress-check — integration checker

The library hides which profiles exist inside the vault file. Most leaks found in existing wallets were **outside**
it: flags in app settings, file and key names, logs, OS backups, keyboards that learn PINs. `duress-check` scans a
wallet's source tree for those traces and prints a pass/fail report, so a wallet team — or its coding agent — can
check an integration before calling it done. The rules follow [docs/INTEGRATION.md](../../docs/INTEGRATION.md).

The reference integration, `demo/flutter`, passes with `--strict`; CI checks that on every push.

The scan is one of the integration checker's three parts ([ROADMAP.md](../../docs/ROADMAP.md)); the other two run
on a device, inside the app's integration tests: the end-to-end PIN scenario (`package:duress/pin_scenario.dart`)
and the app-level timing check (`package:duress/timing_check.dart`); native Android apps use their Kotlin twins in
the AAR (`io.duress.check`, see [ANDROID.md](../../docs/ANDROID.md#scripted-checks-in-instrumented-tests)). A static scan alone cannot prove an
integration is safe: [give `duress-check` the device reports too](#one-report-for-all-three-parts) to get one
verdict over all three.

## Run

Python 3.10+, standard library only. Copy the single file or run it from this repository:

```bash
python3 tools/duress-check/duress_check.py path/to/wallet
```

| Option | Meaning |
| --- | --- |
| `--json` | Machine-readable report (`result`, `findings` with `rule`, `severity`, `path`, `line`, `fix`, `doc`) |
| `--format markdown` | Tables for a PR or GitHub Actions summary. Outputs fixed labels and counts only. Also accepts `--format text` or `--format json`. Choose one output option. |
| `--summary` | Group findings by rule and show device verdicts without paths, snippets or device messages. Exit codes stay the same. Incompatible with `--json`. Errors on stderr may still include paths. |
| `--strict` | Warnings fail the check too |
| `--ignore RULE` | Skip a rule (repeatable). The report says how many findings that hid |
| `--no-inline-ignore` | Report findings that a `duress-check: ignore` comment hides |
| `--exclude GLOB` | Skip paths relative to the root, e.g. `--exclude 'packages/legacy/*'` (repeatable) |
| `--include-tests` | Also scan test directories (`test`, `integration_test`, `androidTest`, `*Tests`, …), skipped by default |
| `--device-report FILE` | Saved output of the app's integration tests, with the device parts' report lines; `-` reads stdin (repeatable). See below |
| `--all` | Fail unless the static scan, the PIN scenario (with `persistentState`) and the timing check all ran and passed |
| `--run-id ID` | Fail any device report line whose `run_id` is not `ID` (see below). Needs `--device-report` or `--all` |
| `--list-rules` | List the rules |

Exit code: `0` pass, `1` the check failed (any error; any finding with `--strict`; with `--all`, a part that did not
run), `2` usage error, nothing to check, or an unreadable device report. A path without any app source, manifest or
Xcode project (a wrong folder, a submodule that was not checked out) is exit 2, not a pass.

It scans Dart, Kotlin, Java, Swift, Objective-C and JS/TS sources (also `.mjs`, `.cjs`, `.mts`, `.cts`), Android app
manifests (those with a launcher activity, and the build types and flavours next to them, except `debug`/`profile`),
their backup-rule XML and layouts, storyboards and `.xib` files, SQLDelight `.sq` and `.sqm` files, `.proto` schemas, Core Data models, `Info.plist`, `.entitlements`, `build.gradle` and `build.gradle.kts`, `pubspec.yaml`/`package.json` dependencies, and Xcode projects for iOS. Build
output, `Pods`, `node_modules`, tests, generated UniFFI bindings (`duress_ffi.*`), `*.g.dart` files and folders that
start with a dot are skipped. Folders named `test`, `build` and the like inside a Dart `lib/` or an Android `src/main/`
ship with the app and are scanned. Only folder names below the root count, not where the checkout lies.

The report says whether it found an Android app and an iOS app. Read that line: the platform rules run only for an app
that was found. Source code without its platform project (an Xcode project that is generated and not committed, an
Expo app without `android/` and `ios/`) is a `not-scanned` warning. Generate the project first, or scan the app's root.

What is skipped on purpose (those directories and files, tests, `--exclude`) is silent. Anything else that cannot be
checked is a `not-scanned` warning; silence it with `--exclude` or `--ignore not-scanned`. Source files may be UTF-8, or
UTF-16/32 with a byte order mark. A symlinked directory inside the root is not followed: its target is scanned where it
is.

## Choose the report format

The output option controls presentation. `--strict`, `--all` and `--run-id` control the verdict.
Use one of these commands from the repository root to compare the same scan.

```bash
python3 -I tools/duress-check/duress_check.py --strict --summary demo/flutter
python3 -I tools/duress-check/duress_check.py --strict --format markdown demo/flutter > scan.md
python3 -I tools/duress-check/duress_check.py --strict --json demo/flutter > scan.json
```

| Reader | Format | Included details |
| --- | --- | --- |
| Developer fixing a finding | Default text | File, line, snippet and remediation |
| Terminal user checking a build | `--summary` | Overall verdict, file count, grouped rules and any device results |
| Reviewers reading a PR | `--format markdown` | Result tables, strict mode and counts. A static-only report says so explicitly. |
| Another tool | `--json` or `--format json` | Structured findings and, for combined runs, details of each part |

Summary and Markdown omit app paths, snippets and free-form device messages from standard output.
Errors on standard error can still contain paths. Keep JSON and raw logs private. Redirect only
standard output to the report. Always check the process exit code, even when a report file exists.

## One report for all three parts

The device parts print their result as one line each, `duress-check-report: {JSON}`
(`report.toReportLine()`, `package:duress/check_report.dart`). The lines contain no PIN values, but they do name the
PIN roles (real, duress, panic) and carry per-role timing, so run the checks only on test vaults and keep the logs as
test artifacts. Save the test output
and give it to `duress-check`:

```dart
// In the app's integration tests, after runPinScenario / measureUnlockTiming:
debugPrint(report.toReportLine(device: Platform.operatingSystem));
```

For the included demo, start in the repository root after [building the platform libraries](../../docs/DEVELOPMENT.md#how-to-run-everything).
Set `DEVICE` to an ID from `flutter devices`. Run the following in Bash. The subshell keeps the
working directory and shell options local. With `pipefail`, a failed Flutter run stops the script
even when `tee` wrote a log successfully.

```bash
(
  set -euo pipefail
  RUN_ID="$(date +%s)-$RANDOM"
  (cd demo/flutter && flutter test integration_test -d "${DEVICE:?Set DEVICE first}" \
    --dart-define="DURESS_CHECK_RUN_ID=$RUN_ID") 2>&1 | tee device.log
  python3 -I tools/duress-check/duress_check.py --all --run-id "$RUN_ID" \
    --device-report device.log demo/flutter
)
```

For a GitHub Actions step, append `--format markdown` to the checker command and redirect
its output with `>> "$GITHUB_STEP_SUMMARY"`. Keep the test and checker exit statuses intact.
A report marked `NOT RUN` means a part was missing. With `--all` this fails the check.

```text
Integration checker: all parts
  static scan    PASS     0 error(s), 0 warning(s)
  PIN scenario   PASS     all 15 checks passed (android, device.log:212)
  unlock timing  PASS     largest |t| = 2.08 (duress vs panic) < 4.5; n = 30 per outcome; median ms: … (android, device.log:341)

PASS: static scan, PIN scenario and unlock timing all passed. …
```

A coding agent integrating the library does not report the integration as done until this passes with `--all`.
The verdict is the checker's own, not the line's `result`:

- **PIN scenario:** every check must pass, and every check of `runPinScenario` must be present. The two that need
  `persistentState` (the app's files and settings outside the vault, compared between profiles and before/after the
  panic) are required with `--all` and only a warning without it. Keys the app passed as `ignoreStateKeys`
  (values that change on their own, such as timestamps) are left out of that comparison; a pattern that would
  ignore every key is refused.
- **Run id:** with `--run-id`, every report line must carry that `run_id` (`package:duress` adds it from
  `--dart-define=DURESS_CHECK_RUN_ID`), so the log of an older run cannot be passed off as this one. An empty
  `--run-id` is refused (exit 2), so an unset CI variable cannot switch the check off.
- **What a device report proves:** that the log you supplied is complete and consistent by the rules on this page and,
  with `--run-id`, carries that run id. It does not prove that the checks ran on a device or that nobody forged the log.
  The lines are printed by the app's own test run and are not signed, so they are only as trustworthy as that test code
  and whatever handles the log afterwards. Review the integration tests, and take the log from a run you control.
- **Unlock timing:** every pair of outcomes must be compared and have `|t| < 4.5`, whatever threshold the report
  used. Every outcome (`real`, `duress`, `panic`, `wrong`) is required with `--all` and only a warning without it:
  the pairs that matter are duress and panic against real. Fewer than 30 samples per outcome is a warning.
- **Several runs** (devices, platforms) are all listed; any failing run fails the whole. With `--all`, every device in
  the reports needs both the PIN scenario and the timing check: a scenario on Android and a timing on iOS is one
  missing part on each. Report lines with different run ids in one call fail, also without `--run-id`.
- **Impossible reports** are refused with exit 2: fewer than 2 samples, a median that is not positive, a key that
  appears twice, a damaged line. A median below the default minimum unlock time is a warning: the build that was
  measured had the padding lowered.
- **Notes** (`notes` in a report line) say what the run left out, such as ignored state keys or a missing baseline.
  They are shown in every format and never fail the check, with `--strict` either. `--summary` and Markdown print a
  fixed label, not the text.
- With `--strict`, warnings of every part fail the check too; with `--json`, `result` is the verdict over all parts
  and `parts` lists each run (`check`, `result`, `summary`, `source`, `device`, `failures`, `warnings`,
  `notes`).

A report line from a newer `package:duress` (another `format`), or one cut by the log, is a usage error (exit 2).
The demo runs this in CI after its end-to-end tests on the Android emulator and the iOS simulator.

### Interpret warnings and missing runs

Read the process exit code first. A completed check returns `0` for a pass or `1` for a failed
verdict. Exit `2` means the command or report could not be processed. Fix the invocation or
collect a complete report before drawing conclusions about the app.

For example, assume the static scan and PIN scenario pass, every timing outcome is present
and every comparison passes. The timing report contains only 10 samples per outcome.

| Options | Timing row | Overall result | Exit |
| --- | --- | --- | ---: |
| `--all` | PASS with a warning | PASS | 0 |
| `--all --strict` | FAIL with the same warning | FAIL | 1 |

Under `--strict`, the warning remains in `warnings`. A failed JSON part can therefore have no
`failures` field. Check each `parts[].result` and the top-level `result`. Text, summary and
Markdown use the same per-run verdict. A passing run on a second device cannot cancel the first.

A missing report is different. If the combined check receives a PIN scenario but no timing
report, timing appears as `NOT RUN` (`missing` in JSON). With `--all`, the overall check fails
even if every supplied run passed. A static scan alone without `--all` or a device log has
no device rows and provides no evidence about device behavior.

## Rules

A name "names a profile" when it contains *duress*, *decoy*, *panic*, *fake*, *hidden* or *coercion*, or a pair
such as *real PIN/wallet*, *active/last/current profile*, *profile count/kind*, *PIN count*. The library's own
identifiers (`package:duress`, `…DuressException`, the `duress/v1/device-secret` label) do not count.

| Rule | Severity | What it finds |
| --- | --- | --- |
| `storage-key` | error | SharedPreferences / UserDefaults / DataStore / secure storage / Hive / AsyncStorage keys or values that name a profile; the PIN, the device secret or a seed, by its own name or in a neutrally named variable, that goes to preferences, UserDefaults (also SwiftUI's `@AppStorage` and `@SceneStorage`, by the key or the property) or a plain file (`writeAsString`, `writeBytes`, `write(to:)`, `RNFS.writeFile`, expo's `writeAsStringAsync`); a key or value naming a duress, decoy or panic feature that a hand-written `toJson`, `toMap` or `toDictionary` writes (warning); such a field in a zustand store with `persist`, in state that redux-persist writes, or in a WatermelonDB column. A warning for a PIN (also a number), a seed, a private key or a passphrase that a class stored by Room, Hive, Drift, Isar, ObjectBox, Realm, SwiftData or Core Data has as a field (`val seedPhrase: String`), for a string naming such a feature in a Swift `CodingKey` enum or in `encode(to:)`, and for a PIN or a seed written as a value to secure storage (`FlutterSecureStorage.write`, `EncryptedSharedPreferences`, Keychain `kSecValueData`, react-native-keychain, expo-secure-store, react-native-encrypted-storage): it is a copy outside the vault, though a migrating wallet may still read it. The device secret belongs there and is not reported, nor are reads and deletes. Also a warning: text written under a key that names a PIN or a seed (`prefs.setString('mnemonic', value)`), whatever the value is called, unless the key or the value says that it is encrypted or only about the secret (`encrypted_seed`, `seed_type`); a key declared apart from the write (`stringPreferencesKey("mnemonic")`) is not judged. Names such as `stealthMode` and `emergencyPin` are a warning. So is a value named only `secret`, `secretBytes`, `walletSecret` or `profile.secret` that goes to a plain file, preferences or UserDefaults (in this library `Profile.secret` is the wallet's seed or key material; see [Known gaps](#known-gaps)) |
| `file-name` | error | File, directory or database names that name a profile (`File(…)`, `getDatabasePath(…)`, `appendingPathComponent(…)`, `"decoy.db"`, …), also when a helper returns the name, a parameter carries it or a field holds it |
| `per-profile-name` | error | File names, settings keys or Keystore/Keychain names built from a profile id (reveals how many profiles exist); use `session.blobName(…)` |
| `keystore-alias` | error | Android Keystore aliases or Keychain service/account/label/tag that name a profile (Swift and Objective-C dictionary literals, `CFDictionarySetValue`, `setObject:forKey:`) |
| `not-scanned` | warning | Something that should have been checked was not: a source file over 2 MiB, a manifest, resource or project file over 16 MiB, broken layout or backup-rule XML, a dangling symlink, an unreadable, non-regular or non-text file, an unreadable directory, or a symlinked directory that leads outside the scanned root. Also a comment or string that never closes, a call or file too large, or a call nested too deeply (over 100 levels), to follow to the end, and app code without its platform project. Reported once per path, so `--strict` fails |
| `ignore-comment` | warning | A `duress-check: ignore` comment that is not written as [below](#false-positives), or that names an unknown rule. It hides nothing |
| `log-leak` | error | Logs, crash reports and analytics (`print`, `debugPrint`, `debugPrintSynchronously`, `Log.d`, `Timber` (also `Timber.tag(…)`), `NSLog`, `logger.*`, `log?.call`, `logEvent` (also Kotlin's `logEvent(…) { param(…) }`), Crashlytics, Sentry, …) that name a profile, or that take the PIN, the device secret or a seed by its own name (`Log.d("t", pin)`, `"pin=$pin"`; `getPin()`; not `pin.length`, a comparison or a plain string) or a neutrally named variable holding the PIN, the device secret, a seed or a profile word (`val x = pin; Log.d("t", x)`); also when a helper returns the message, a parameter carries it or a field holds it. A message about the result or outcome of an unlock (`unlock_result`) is a warning |
| `lock-file` | warning | A call that deletes a file named `….lock`, directly or through the variable that is visible there: the vault's lock file must stay, or two processes can hold "the same" lock. Also a call that deletes the folder the vault is in, or one above it, with everything inside (Dart `delete(recursive: true)`, `deleteRecursively()`, `FileUtils.deleteDirectory`, `removeItem`), when the scan can follow both that folder and the path `Vault.withFile` opens |
| `profile-text` | warning | A condition that names a profile and chooses between two different texts (`isDecoy ? 'Vault' : 'My wallet'`, Kotlin `if (isDecoy) "…" else "…"`): every profile must show the same words. Not found: `when`, `switch`, texts held in variables. In management screens behind `openAdmin` such texts are fine: ignore them with a comment |
| `clipboard-seed` | error | A seed phrase, mnemonic or private key copied to the clipboard: by name (`mnemonic`, `secret`, `words`, `keyBytes`, …, also inside string interpolation) or through a local variable assigned from one, also as text (`words.join(' ')`), or from the PIN or the device secret; values named as public (`address`, `xpub`, …) pass. A warning for a seed, mnemonic or recovery phrase shown as selectable text (`SelectableText`, `SelectionArea`, `UITextView`, `SelectionContainer`, `textIsSelectable`, `.textSelection(.enabled)`, `<Text selectable>`) |
| `share-seed` | error | A seed phrase, mnemonic or private key handed to the system share sheet, by name or through a local variable made from one: `Share.share` and `ShareParams` (share_plus), `EXTRA_TEXT` and `ShareCompat` on Android, `UIActivityViewController` and `ShareLink` on iOS, `Share.share` in React Native. Shared files are not looked into |
| `device-secret` | error | `VaultConfig` without a device secret, or with `null`/`nil`; a secret cleared after construction (`copyWith(deviceSecret: null)`, `copy(deviceSecret = null)`, `config.deviceSecret = null`); a constant (a literal, or one built from literals only, such as `List.filled(32, 7)` or the hash of a string), new random bytes on every start, or a device identifier (`identifierForVendor`, `ANDROID_ID`) in its place, also when a variable of the same function or file holds it before the call (Kotlin, Java, Dart, Swift). The secret given to `copy`, `copyWith` or `replace` is judged the same way (only a labelled `deviceSecret`). A `VaultConfig` made without one passes if this config gets it afterwards, by a chained `copy`, `apply` or `also` or through the variable that holds it (not in Dart). It does not pass if the same function opens a vault with the variable before the secret is assigned, or after an `if` without `else` that holds the assignment, or if the result of `copy` is dropped. Random bytes that are stored, returned, passed elsewhere or possibly loaded first are not reported. A warning when the secret comes from a helper declared in the same file that returns a nullable type, or from `?.`, `as?`, `try?` or a platform-channel `invokeMethod<T>`, with no null check. A vault that the code only deletes or disposes of, `final v = Vault.withFile(…, config: VaultConfig())` with `v.delete()` and `v.dispose()` and no other use, needs no secret: deletion never unlocks |
| `unlock-padding` | error | `VaultConfig(minUnlockMs: 0)` (the padding that hides which PIN was entered is off); a value below the default 750 ms is a warning; the value may be a literal, an expression such as `64 * 1024` or `1 << 16`, a cast (`UInt64(750)`, `750.toULong()`) or a named constant defined in the file or once in another file of the same language, a `Duration` in milliseconds, or a condition (its lower branch; with a condition about the build type, such as `kDebugMode`, `!BuildConfig.DEBUG` or `kReleaseMode`, the value a release build uses) |
| `weak-kdf` | warning | `KdfConfig` with an `mCostKib` (resolved like `minUnlockMs`) below 65536 (64 MiB) or `tCost` below 3: every PIN becomes cheaper to guess; also values outside what the library accepts (`mCostKib` above 262144 or below 8 × `pCost`, `tCost` not 1 to 8, `pCost` not 1 to 4), with which no vault is made |
| `pin-check` | warning | `addPanic` in an app that uses the library and calls `checkPins` nowhere: the vault compares PINs only for equality, so a panic PIN one typing error away from the real PIN is accepted. One call anywhere in the app is enough; whether every new PIN passes through it is not checked |
| `v2-upgrade` | error | Format v2 preview: `upgradeToV2()` on a session (`vault.unlock(…).upgradeToV2()`, a variable that holds an unlock, a name declared as `Session`). It works for the real PIN and fails for a decoy's. On the `Admin` from `create` or `openAdmin` it passes; whether `openAdmin` only finishes a new setup is not checked. Needs the library's import in the app |
| `v2-pin-change` | warning | Format v2 preview: `PinChangeLimit` handled differently from `PinInUse` (a catch block, a branch of `when` or `switch`, or a condition whose code stands nowhere else in the file), `PinInUse` with an answer of its own where the limit falls through to another one, or `maxSessionRotations()` called in the app. The code is compared, not the text on the screen: two names for the same message are reported, and a difference made in another file is not seen. Needs the library's import in the app |
| `app-storage` | warning | `Vault.withStorage(…)` or `Vault.withStorageAndLockFile(…)`: the app's storage must replace bytes atomically and never go back to an older copy; with `withStorage` it must also be opened from one process only; `Vault.withFile` does all of this |
| `pin-keyboard` | error | Flutter `TextField`s (also `TextFormField`, `CupertinoTextField`, `EditableText`) for PINs or seeds (obscured, or named pin/password/seed/mnemonic) without `enableIMEPersonalizedLearning: false`; Android password `EditText`s without `flagNoPersonalizedLearning` (judged one by one; code that sets `IME_FLAG_NO_PERSONALIZED_LEARNING` exempts a field only when the same source refers to it through `R.id.x` or a view-binding property, or inflates its layout with `R.layout.x` when that layout has a single password field; an IME-flag helper in a file that does not reference the field no longer exempts it and is reported as an error); Jetpack Compose fields (`TextField`, `OutlinedTextField`, `BasicTextField`, the `SecureTextField`s) for PINs or seeds when no `InterceptPlatformTextInput` in the app sets `IME_FLAG_NO_PERSONALIZED_LEARNING`. If the scanner finds an interceptor but cannot verify that it wraps the field, it warns. See [Keyboard warnings](#keyboard-warnings) for UIKit and React Native. Only `enableSuggestions`/`autocorrect`/`autoCorrectEnabled` missing is a warning. SwiftUI `TextField`s for PINs or seeds are warnings: use `SecureField` for a PIN, `.autocorrectionDisabled()` on a seed field, and reject custom keyboards (`shouldAllowExtensionPointIdentifier`) |
| `pin-auto-submit` | warning | `onCompleted:` handlers and `onChanged` that compare the input length (inline, or in the function a tear-off such as `onChanged: _onPinChanged` names in the same file): a PIN checked at a fixed length reveals which PIN is which |
| `android-backup` | error | The app manifest leaves backup on without rules that exclude the vault from cloud backup, device-to-device transfer and Android ≤ 11 backup. No rules are needed when the scan can follow every vault and SDK file and all of them are in `noBackupFilesDir` or a cache directory. `allowBackup="false"` without `<device-transfer>` rules is a warning (Android 12+ still transfers). Rules that exist but leave out the path `Vault.withFile` opens are an error: the scan follows that path from `filesDir`, `noBackupFilesDir`, `getApplicationSupportDirectory()` and the other app directories through variables and functions in the same file, string constants anywhere and a function, property or getter that exactly one other file of the same language (Kotlin and Java, Dart, Swift) declares as a class member or at the top level (`paths.vaultFile()`, `Paths.dir`), and reports a warning when part of the path is a name it cannot follow. Rules that exclude only the vault file itself (`files/s/c7`) are a warning: its `.tmp` (a full vault copy after an interrupted write) and `.lock` siblings stay in the backup, so exclude the directory (excluding `.tmp` and `.lock` by name too also satisfies the check). The same goes for wallet SDK files: a path built with `session.blobName(...)` or a database or wallet file literal (`wallet.db`, `bdk.sqlite`), also one held in a constant or getter, that the rules still back up is an error naming it as an SDK file |
| `ios-backup` | error | Nothing in the code sets `isExcludedFromBackup` (a line that sets it to `false` or `@NO` does not count). Set it on the vault's directory, not the file: the library replaces the file by rename on every write. When the scan can follow every exclusion (Swift `setResourceValues`, the callers of a helper that sets it, a Flutter channel call such as `invokeMethod('excludeFromBackup', dir.path)`) and the path `Vault.withFile` opens from `getApplicationSupportDirectory()`, `.applicationSupportDirectory`, `.documentDirectory` and the other container directories, an exclusion that does not cover the vault's directory, or one set on the vault file itself, is an error (a warning when part of a path is a name it cannot follow; a path through a member that exactly one other Swift or Dart file defines, such as `Dirs.support`, is followed). A vault in `Library/Caches` or `tmp` is never backed up. SDK files (`session.blobName(...)` or a database or wallet file literal, also in a constant or getter) are judged the same way against every exclusion, and one set on the SDK file itself counts. Warning: `UIFileSharingEnabled` or `LSSupportsOpeningDocumentsInPlace` opens the Documents folder to the Files app or a computer, unless every vault path the scan can follow is outside it |
| `android-recents` | warning | No `FLAG_SECURE` (outside `clearFlags`) / `setRecentsScreenshotEnabled(false)` or a known plugin for it; also when the manifest declares several Activities and some of them (and their superclasses) never set it; only Activities found in the sources are judged (library Activities and aliases are not) |
| `ios-protection` | warning | File protection turned off: `NSFileProtectionNone` as the default in an `.entitlements` file, or `FileProtectionType.none`, `.noFileProtection` and the like in Swift or Objective-C code. The default keeps files encrypted from a restart until the first unlock |
| `ios-snapshot` | warning | No blur or cover for the app-switcher snapshot (`UIVisualEffectView`, a known plugin, or `AppLifecycleState.inactive` / `AppState.addEventListener` with a drawing construct such as `BackdropFilter`, `ImageFilter.blur` or a privacy-cover widget within about 1500 characters of it, …) |
| `background-lock` | warning | No code in the app reacts when it goes to the background: no `AppLifecycleListener` or `AppLifecycleState`, no `onStop`/`onPause` or `ON_STOP`, no scene phase or resign-active hook, no React Native `AppState`. A hook that exists is not judged: it may only cover the screen |

For `storage-key`, `file-name` and `keystore-alias` the name is judged by what lands on disk: string literals and
the values of string constants defined in the scanned sources (`const val DIR = "decoy"`). A word that only an
identifier carries, whose value the scan cannot see (`decoyStorage().name(…)`), is a warning. "hidden" counts only
next to wallet, profile, vault, account, seed or PIN; a hidden balance is not a profile. `context.getString(R.string.…)`
is a UI string, not a setting.

The backup rules judge the vault's and the SDK files' paths as far as the scan can follow them (see the table). For a path
it cannot follow at all they only check that the protection exists somewhere in the app. The screenshot rules never show
that the right screen is covered.

## False positives

A finding can be wrong — for example a product called "Panic Button". Silence it where it happens:

```dart
debugPrint('Panic Button Ltd.'); // duress-check: ignore[log-leak]
```

A comment on a line of its own covers the next line. `duress-check: ignore` without a rule list silences every rule on
that line; it must be the last words of the comment. With a list, a reason may follow:
`duress-check: ignore[log-leak, file-name] -- product name`. In XML use `<!-- duress-check: ignore[pin-keyboard] -->`.
Only a real comment counts, not the same words in a string. Any other spelling keeps the finding and adds an
`ignore-comment` warning. Every report format says how many findings comments and options hid, so a reviewer can see
them; `--no-inline-ignore` shows them. Commented-out code, such as a `prefs.setBool('decoy', …)`, is not reported.

## Keyboard warnings

- For Compose, the scanner recognizes trailing lambdas on a direct interceptor and on the expression-bodied
  wrapper shown in [INTEGRATION §3](../../docs/INTEGRATION.md#3-ui-behaviour-r14). When it cannot confirm the
  scope, check that the interceptor actually wraps the field, including across screen and function boundaries.
- For Swift UIKit, a named `UITextField` for a PIN should set `isSecureTextEntry = true`. A visible seed field
  should set `autocorrectionType = .no`. Review the app's custom keyboard policy separately.
- For React Native JSX, use `secureTextEntry` for PINs and explicitly disable `autoCorrect` and `spellCheck`
  for visible seeds. These options alone do not guarantee that a keyboard cannot retain input.

## Known gaps

A pass means that none of the patterns the tool knows was found. It does not mean that the app leaks nothing. Not found:

- **Background lock.** `background-lock` only reports an app in which nothing reacts to the background. A lifecycle hook
  in the source does not show whether it locks the wallet or only covers the screen
  ([INTEGRATION §3](../../docs/INTEGRATION.md#3-ui-behaviour-r14)), so a pass does not mean that the app locks. Test this
  by hand.
- **Models and serialization.** Fields are checked in classes marked for Room, Hive, Drift, Isar, ObjectBox, Realm,
  SwiftData and Core Data, with a warning in `@Serializable`, `@JsonClass`, `@JsonSerializable` and `Codable` ones, in
  hand-written `toJson`, `toMap` and `toDictionary` methods (warning), and in zustand `persist`, redux-persist and
  WatermelonDB. In Swift also the strings of `CodingKey` enums and `encode(to:)`. Not found: serializers with other names, keys held in constants, a zustand creator
  or options passed by name, redux state reached through a package alias or `configureStore`, MobX, Jotai, Pinia and
  other stores, and flags or lists that show how many profiles exist (`isReal`, `primaryWallet`, `List<Profile>`).
- **Deleting the vault's folder** is not found when the folder is a parameter, when the app empties it file by file, or
  in JavaScript and Objective-C.
- **A zero buffer in a variable** (`val s = ByteArray(32)`) given as the device secret is not reported: other code may
  fill it, and the library refuses an all-zero secret.
- **Values the scan cannot work out:** `BuildConfig` fields, `String.fromEnvironment`, a vault path that comes from
  dependency injection or a constructor parameter, and a device secret that a helper function makes from random bytes or
  a device identifier.
- **Secrets in a database or behind a wrapper.** A PIN, seed, private key or passphrase field is found by its name in a stored Kotlin, Java, Dart or
  Swift class or Java record, in a WatermelonDB column, in a SQLDelight file, and in a `CREATE TABLE` or
  `ALTER TABLE … ADD` statement in the code (the first such column on a line), also one joined with `+` from strings and
  constants, appended to one `StringBuilder` or variable, or in a list that is joined at once. A
  condition or a loop may stand between the pieces of a `CREATE TABLE` within one block; pieces added by another function
  or class are not followed, nor is a neutral name. Also found: attributes in the current version of
  a Core Data model, and fields of the protobuf messages that a DataStore `Serializer` in the app stores, with the messages they
  hold, also from directly imported files. Other messages are taken for network formats. A device secret, PIN or seed that
  `buildConfigField` or `resValue` writes into the app is reported by its name, outside the debug build type. The scan does not see whether the database is encrypted. A value written through another secure storage wrapper is not reported.
  `EncryptedSharedPreferences` is recognised only when the same file creates it.
- **Selectable text** is judged by the name of what it shows. A seed in a neutrally named variable is not found, nor is a
  `SelectionArea` around a widget that another class or function builds, or a UIKit text view of another
  object whose type the file does not show. A text view that the same class declares in another
  file or inherits is found, and so is one of a variable with a known type (`cell.phraseView` after
  `let cell = … as! WordCell`, `cells[0].phraseView` with `var cells: [WordCell]`). An outlet whose selection is off in every storyboard is not reported.
- **A value only called `secret`** is reported (warning) when it is written to a plain file or preferences as it is or
  through a conversion (`base64Encode`, `toString`, `toList`, …). Not reported: names with any other word
  (`clientSecret`, `apiSecret`, `sharedSecret`, `secretName`, `secretsCount`), members of `client`, `config`, `api` and
  the like, a copy under a neutral name, a value passed through another call (`jsonEncode` and the conversions aside),
  inside a list, map or object, and logs. The name alone cannot say whose secret it is, so these limits avoid false
  alarms. Silence a `secret` that is not the wallet's with a comment.
- **Other ways to write or keep a secret:** Kotlin and Java `Files.write`, `FileWriter` and
  `FileOutputStream(…).use { it.write(…) }`, Dart `openWrite()..write(…)` and `RandomAccessFile`, `rememberSaveable` for
  a PIN, Crashlytics `setAttributes`, and names of WorkManager jobs.
- **Neutral names.** A PIN or seed field named `code`, `words` or `input` with no telling label, a `UITextField` set up
  through a lazy property, an outlet that no storyboard or `.xib` file in the project connects, a settings object whose type and name say nothing, and a secret whose name the
  scan does not know.
- **Other files:** storyboards beyond their PIN and seed fields and text views, `Info.plist` beyond the shared Documents folder, entitlements beyond file protection (iCloud included), Gradle files beyond `allowBackup` placeholders and secrets in build fields, `.vue` and `.svelte`. Files named `*_test.dart` are skipped even inside `lib/`.
- **Several apps in one repository.** Evidence found in one app counts for all of them. Scan each app's folder on its
  own. A launcher activity declared in a library module makes that module's manifest the one that is judged.
- **Known false positives:** "real account" or "active profile" as ordinary product words (a bank account, a user
  profile type). Silence them with a comment. TLS pins (`certificatePin`) and P2P seeds (`seedNodes`, `dnsSeed`) are known and
  not reported.

More limits, by area:

- Compose call graphs, name resolution and arbitrary wrappers. UIKit checks only cover direct Swift constructor
  assignments and nearby property assignments. JSX checks look for literal `<TextInput>` tags and explicit
  props. Aliases, prop spreads, dynamic values and indirect setup need manual review.
- Notifications, network sync of several profiles, biometrics and PIN length policy (`docs/INTEGRATION.md` §3, §5).
  The library accepts any non-empty PIN: requiring 6 or more digits is the wallet's job, and the scan cannot see a
  length rule in UI code.
- SDK files named another way, among them directories from `getDir(name)`. Files built with `session.blobName(...)` or a database or wallet file literal (`.db`,
  `.sqlite`, `.realm`, `.isar`, `.hive`, `.wallet`, `.keys`) in a statement that starts in a known app directory are
  judged like the vault, and so is a name kept in a constant, getter or zero-argument function whose whole value is such
  a literal or one `blobName(...)` call (the same file, or one definition in another file of the same language;
  several definitions are a warning). A name built from other values or passed through parameters is not. The vault's path is
  checked when the scan can follow it from a known app directory (Android: Kotlin, Java or Dart; iOS: Swift or Dart),
  also through a member that exactly one other file of the same language defines (`paths.vaultFile()`); a member
  defined in several files is a name it cannot follow, and a local variable of another file is not seen. On iOS
  nothing is judged while one exclusion goes somewhere the scan cannot follow (a value from a channel without a Dart
  caller, Objective-C, React Native).
- Data flow for file names and log messages: a helper that returns the name or message, a parameter up to two call
  steps away (call sites in other files count) and a field of the same class are followed. In Dart, Kotlin, Java and
  Swift a helper may be declared in another file of the same language if exactly one definition fits: a top-level one
  for a bare name (`message()`), a member for `Names.file()` or for a variable that the file declares with that type,
  including a member that the type inherits or gets from an extension. In JS/TS a bare name is followed through a
  relative named import to the one exported top-level definition. Not followed: an overridden or overloaded inherited
  member, `super.name()`, a member of a variable whose type the file does not show, a name defined in two places, a
  third parameter step, a closure or function reference, default and namespace imports, `require`, path aliases,
  re-exports, and a helper in another Objective-C file.
- Objective-C messages: only `NSUserDefaults` keys and values, the clipboard, Keychain attributes and logs. A
  store of your own is judged by the code inside it.
- Data flow beyond one step inside a file for anything else: a device secret from a helper declared in another file or
  with a null check the scan cannot see (a name checked anywhere in the file is not reported). A secret is
  followed only through assignments inside one file and one function (`val x = pin`, a variable later passed to
  `unlock`, one more step: `val y = x`); a neutral name that gets its value through a call, a parameter or another
  file is not seen. `minUnlockMs` and `KdfConfig` are
  judged when the value is an integer expression or a constant the scan can resolve (see `unlock-padding` and
  `weak-kdf`); a value it cannot evaluate, such as one measured at run time, is not reported. Neither is a name that is
  assigned again, defined twice in the file or also a parameter: the scan does not tell the scopes apart.
- A call counts as the secret only without arguments and with a name such as `getPin`, `readPin` or `currentPin`.
- Anything that happens at run time: that is what the PIN scenario and the timing check are for (above).

Tests: `python3 tests/python/test_duress_check.py`.
