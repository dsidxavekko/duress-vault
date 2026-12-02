# duress-check — integration checker (static scan)

The library hides which profiles exist inside the vault file. Most leaks found in existing wallets were **outside**
it: flags in app settings, file and key names, logs, OS backups, keyboards that learn PINs. `duress-check` scans a
wallet's source tree for those traces and prints a pass/fail report, so a wallet team — or its coding agent — can
check an integration before calling it done. The rules follow [docs/INTEGRATION.md](../../docs/INTEGRATION.md).

The reference integration, `demo/flutter`, passes with `--strict`; CI checks that on every push.

This is the first part of the integration checker in [ROADMAP.md](../../docs/ROADMAP.md). The end-to-end PIN
scenario and the app-level timing test on a device are still to come; a static scan alone cannot prove an
integration is safe.

## Run

Python 3.10+, standard library only. Copy the single file or run it from this repository:

```bash
python3 tools/duress-check/duress_check.py path/to/wallet
```

| Option | Meaning |
| --- | --- |
| `--json` | Machine-readable report (`result`, `findings` with `rule`, `severity`, `path`, `line`, `fix`, `doc`) |
| `--strict` | Warnings fail the check too |
| `--ignore RULE` | Skip a rule (repeatable) |
| `--exclude GLOB` | Skip paths relative to the root, e.g. `--exclude 'packages/legacy/*'` (repeatable) |
| `--include-tests` | Also scan test directories (`test`, `integration_test`, `androidTest`, `*Tests`, …), skipped by default |
| `--list-rules` | List the rules |

Exit code: `0` pass, `1` the check failed (any error; any finding with `--strict`), `2` usage error.

It scans Dart, Kotlin, Java, Swift, Objective-C and JS/TS sources, Android app manifests (those with a launcher
activity, not `debug`/`profile`), their backup-rule XML and layouts, `pubspec.yaml`/`package.json` dependencies,
and Xcode projects for iOS. Build output, `Pods`, `node_modules`, generated UniFFI bindings (`duress_ffi.*`) and
`*.g.dart` files are skipped.

## Rules

A name "names a profile" when it contains *duress*, *decoy*, *panic*, *fake*, *hidden* or *coercion*, or a pair
such as *real PIN/wallet*, *active/last/current profile*, *profile count/kind*, *PIN count*. The library's own
identifiers (`package:duress`, `…DuressException`, the `duress/v1/device-secret` label) do not count.

| Rule | Severity | What it finds |
| --- | --- | --- |
| `storage-key` | error | SharedPreferences / UserDefaults / DataStore / secure storage / Hive / AsyncStorage keys or values that name a profile |
| `file-name` | error | File, directory or database names that name a profile (`File(…)`, `getDatabasePath(…)`, `appendingPathComponent(…)`, `"decoy.db"`, …) |
| `per-profile-name` | error | File names, settings keys or Keystore/Keychain names built from a profile id (reveals how many profiles exist); use `session.blobName(…)` |
| `keystore-alias` | error | Android Keystore aliases or Keychain service/account/label/tag that name a profile |
| `log-leak` | error | Logs, crash reports and analytics (`print`, `Log.d`, `Timber`, `NSLog`, `logger.*`, `logEvent`, Crashlytics, Sentry, …) that name a profile |
| `clipboard-seed` | error | A seed phrase, mnemonic or private key copied to the clipboard |
| `device-secret` | error | `VaultConfig` without a device secret, or with `null`/`nil` |
| `pin-keyboard` | error | Flutter `TextField`s for PINs or seeds (obscured, or named pin/password/seed/mnemonic) without `enableIMEPersonalizedLearning: false`; Android password `EditText`s without `flagNoPersonalizedLearning`. Only `enableSuggestions`/`autocorrect` missing is a warning |
| `pin-auto-submit` | warning | `onCompleted:` handlers and `onChanged` that compare the input length: a PIN checked at a fixed length reveals which PIN is which |
| `android-backup` | error | The app manifest leaves backup on without rules that exclude the vault from cloud backup, device-to-device transfer and Android ≤ 11 backup. `allowBackup="false"` without `<device-transfer>` rules is a warning (Android 12+ still transfers) |
| `ios-backup` | error | Nothing in the code sets `isExcludedFromBackup`. Set it on the vault's directory, not the file: the library replaces the file by rename on every write |
| `android-recents` | warning | No `FLAG_SECURE` / `setRecentsScreenshotEnabled(false)` or a known plugin for it |
| `ios-snapshot` | warning | No blur or cover for the app-switcher snapshot (`UIVisualEffectView`, `AppLifecycleState.inactive`, a known plugin, …) |

The backup and screenshot rules only check that the protection exists somewhere in the app, not that it covers the
right file or screen.

## False positives

A finding can be wrong — for example a product called "Panic Button". Silence it where it happens:

```dart
debugPrint('Panic Button Ltd.'); // duress-check: ignore[log-leak]
```

A comment on a line of its own covers the next line; `duress-check: ignore` without a rule list silences every rule
on that line. Comments and string contents are parsed, so a commented-out `prefs.setBool('decoy', …)` is not
reported.

## Not covered yet

- Jetpack Compose text fields, SwiftUI `TextField`s, React Native `TextInput` keyboard options.
- Notifications, network sync of several profiles, biometrics and PIN length policy (`docs/INTEGRATION.md` §3, §5).
- Whether the files excluded from backup are actually the vault and SDK databases.
- Anything that happens at run time: see the end-to-end scenario and the app-level timing test in the roadmap.

Tests: `python3 tests/python/test_duress_check.py`.
