# Changelog

Notable changes in each release of duress-vault. All releases so far are pre-releases: **not audited, do not
protect real funds with them.** Vulnerabilities are reported privately (see [SECURITY.md](SECURITY.md)); a fixed
vulnerability with a public identifier is listed under its release. None has been published so far.

Versions follow [Semantic Versioning](https://semver.org); the vault file format has its own version in
[docs/SPEC.md](docs/SPEC.md).

**Upgrading.** `main` and the latest release are supported ([SECURITY.md](SECURITY.md)): a fix comes as a new release, and
earlier releases get none. Upgrade by replacing the package with the new one and checking its checksums and attestation.
Every release through alpha.11 uses vault format v1, so existing vault files open unchanged, except one created with KDF
costs above the current limits, which returns `Corrupt`.
Changes that need action from an app are listed under **Changed** with the steps to take. A format change comes with a
one-way migration of the whole file that the app requests explicitly from a primary session; ordinary unlocks never
change the format ([SPEC §10.3](docs/SPEC.md#103-format-migration)).

## Unreleased

### Experimental

- Added explicit one-way migration from v1 to v2 and PIN changes through a primary or decoy session.
  Creation still writes v1. Before testing migration, update every reader and allow 16,929 bytes in
  custom storage. Released packages through alpha.11 cannot reopen v2. See the [API notes](docs/API.md#experimental-v2).
- v2: SPEC, API.md and the doc comment of `change_pin` say that earlier PINs are not remembered: a session may set a PIN
  that was replaced before, and each change counts. Behaviour and format are unchanged.
- `open_admin` checks the PIN and the real profile's directory under one storage lock. Before, a change by another
  process between the two could make the right PIN fail with `Corrupt`; access was never granted by mistake.
- v2: a panic session holds the profile of the decoy it opens. `change_pin` replaces the PIN that was typed, so the old
  panic PIN is refused afterwards and the decoy's own PIN stays; the session returns the decoy's result from
  `upgrade_to_v2` and checks its envelopes on saves, so no call tells the two apart (except PINs of slots the panic
  wiped, which only someone who knows them can test). `upgrade_to_v2` of a vault with decoys requires a device
  secret. `change_pin` rejects an empty PIN before touching storage and runs Argon2id outside the storage lock;
  `upgrade_to_v2` refreshes the migrating session's profile. `open_admin` rejects an empty PIN like `unlock`.
  `FileStorage` refuses a path without a file name and a non-regular file at the vault path (a FIFO no longer blocks
  the read).
- v2: a session's `change_pin` is limited to 5 attempts, because its `PinInUse` answer shows whether a guessed PIN is
  in use. Decoy and panic sessions share one count between two primary unlocks; each attempt is stored before the PIN
  is compared and is not given back. After the fifth the call returns the new error `PinChangeLimit`. Only a
  successful primary `unlock` or `open_admin` resets the count. A primary session counts its own 5 attempts in memory:
  in the file they would be missing in a decoy unlocked later and show that another profile exists. The call no longer
  counts a failed attempt and never wipes the vault, so retyping your own PIN cannot destroy it. `Admin` PIN changes
  are not limited. Apps can read the limit with `maxSessionRotations()`.
- v2: a primary PIN change, and an admin change of a decoy or panic PIN, now replaces the slot's data key. A decoy or
  panic session's change keeps it, as does an admin change while a damaged panic slot exists.
- v2: a decoy or panic session's PIN change now also seals the slot of that PIN again, as a primary's always did. Before,
  only the envelope changed, so someone with two copies of the file and the device secret (or a vault without one) could
  tell that the change was not made by the primary profile. The format is unchanged and existing v2 files open.
- v2: the file now holds the count of session changes and is 16,929 bytes. Files written by earlier builds of this
  preview (16,925 bytes) no longer open (`Corrupt`); create a new test vault.
- v2: the migration also rewrites free slots, an `Admin` handle holding another profile's session can no longer change
  or test PINs, and `check_storage` stores files of both lengths, so a storage limited to the v1 size fails it.

### Added

- `checkPins` (Rust `check_pins`) checks new PINs before they are used: too short, repeated, a panic PIN within two
  typing errors of the real or a decoy PIN or sharing its beginning, and, as a warning, runs, repeated blocks and
  dates. The vault still accepts any non-empty PIN. The demo uses it instead of its own copy of the rule. No format
  change.
- `duress-check` has a new warning, `pin-check`: the app calls `addPanic` but never `checkPins`. With `--strict` it
  fails the check.
- `duress-check` finds a constant device secret also when it is built by a call (`List.filled(32, 7)`, the hash of a
  literal) or held in a variable, and `lock-file` warns when the app deletes the folder the vault is in. `clipboard-seed`
  follows text made from the words (`final text = words.join(' ')`).
- `duress-check` has a new error, `share-seed`: a seed phrase or private key handed to the system share sheet. `storage-key`
  also warns about text stored under a key that names a PIN or a seed (`prefs.setString('mnemonic', value)`).
- `duress-check` also finds a PIN, seed or key kept in a Java entity, a WatermelonDB column or an SQL `CREATE TABLE` or
  `ALTER TABLE` statement, profile words in fields of Java entities, and a seed in a `UITextView` that the class
  declares in another file or inherits.
- `duress-check` follows an SQL statement joined from several strings and constants, and reads Java records, SQLDelight
  `.sq` and `.sqm` files, text views of another object (`cell.phraseView`) and the PIN and seed fields of storyboards
  and `.xib` files. A text view whose selection is turned off in the storyboard is no longer reported.
- `duress-check` follows an SQL statement through a `StringBuilder`, a variable that grows and a joined list, and reads
  Core Data models, the protobuf schema of a Proto DataStore and text views of an array element (`cells[0].phraseView`).
  `ios-backup` warns when `Info.plist` opens the Documents folder to the Files app or a computer, unless the vault is
  known to be elsewhere.
- `duress-check` has a new warning, `ios-protection`: file protection turned off in the entitlements or in the code. With
  `--strict` it fails the check. It also follows SQL with a condition or a loop between its pieces and imported protobuf
  messages, reports a device secret, PIN or seed written into the app by `buildConfigField` or `resValue`, and no longer
  reports `android:allowBackup="${name}"` when Gradle sets the placeholder to `false`.
- `duress-check` no longer reports `device-secret` for a vault opened without a device secret when the function uses it
  only to call `delete` or `dispose`. Any other use is still an error.
- The PIN scenario (Dart and Kotlin) can compare the currency, language and network of the decoy with those of the real
  wallet: pass them as `ScenarioScreen.settings`. Without them the report has a note.

- `checkStorage` has a ninth check, `deletes`: after `delete` nothing may be left, also for a second instance.
- `duress-check` finds a PIN or seed in SwiftUI's `@AppStorage` and `@SceneStorage`, in files written through
  react-native-fs and expo-file-system, profile words in `AsyncStorage.multiSet` and in the block of Kotlin's
  `logEvent(…) { param(…) }`, and a device secret made from `ANDROID_ID` through any context or one more variable.
- `duress-check` has two rules for the v2 preview. `v2-upgrade` (error): `upgradeToV2()` on a session, which fails for a
  decoy's PIN. `v2-pin-change` (warning): `PinChangeLimit` and `PinInUse` get different answers, or the app reads the number of
  changes. With `--strict` the warning fails the check.

### Changed

- **Action needed for storage of your own:** `VaultStorage` has a new method, `delete()`, and code that implements the
  interface does not compile without it (in Python the call fails). Remove the bytes so that `load` returns nothing;
  storage that holds nothing is not an error. `Vault.delete()` now works with `withStorage` and
  `withStorageAndLockFile` and waits for a running unlock. Before, it failed with `Io` and the app removed the bytes
  itself, and an unlock that was still running could write the erased vault back, so that the old PIN opened it again.
  Erase only through `Vault.delete()`. Existing vaults and the file format are unchanged; apps on `withFile` need no
  change.

### Fixed

- The iOS migration example could delete the old wallet before a restart if the Keychain failed once right after the
  vault was made. If you copied it, set `movedInThisRun` before `create`.
- The Kotlin unlock examples lost an open session when the coroutine was cancelled during the unlock, which left its keys
  in memory until garbage collection. They now wipe it.
- `duress-check` no longer reports missing backup rules when every vault and SDK file is in `noBackupFilesDir` or a cache
  directory, nor TLS pins (`certificatePin`) and P2P seeds (`seedNodes`) as the PIN or the seed.
- `duress-check` judges `minUnlockMs` under a condition about the build type by the value a release build uses. Before,
  `kDebugMode ? 750 : 0` passed, and the correct `kReleaseMode ? 750 : 0` was reported.
- `duress-check` finds `allowWithoutDeviceSecret` turned on by an expression (`!false`, `lowEnd ? true : false`), not only by
  `true` or a constant. A value that is true only in debug builds still passes.

### Documentation

- INTEGRATION.md §1 shows how to tell that the device key is kept in software only. §3 explains how to prepare for a
  border by changing the real PIN, and warns against funding a decoy from the real wallet.

- SPEC §3.1 says that a writer must name the real profile's slot in the `wipe` list of every panic PIN. The library always
  did, but the text did not require it, so another implementation could write a panic PIN that wipes nothing.
- README, SECURITY.md and SPEC §9 say that an older copy of the vault file, put back on the same phone, undoes a panic or
  an auto-wipe, and not only the failed-attempt count. The limit is not new; a test records it now.
- API.md no longer tells apps to read the first byte of the file after `Corrupt`: files of a newer
  format have their own error, `UnsupportedVersion`, so another first byte means damage, not "update the app".
- README states the limits of the panic wipe, of equal work per attempt and of heap wiping more exactly. DEVELOPMENT.md
  describes the migration as it works and lists every core test file.
- INTEGRATION.md §6 and the checklist in GETTING-STARTED.md advise wallets to warn about the legal risk of a panic PIN on
  the screen that turns it on.
- The guides ask wallets to check some words of the recovery phrase before a panic PIN or auto-wipe can be turned on, not
  only to show a warning (INTEGRATION.md §6, GETTING-STARTED.md §7).
- README, ASSURANCE.md, DEVELOPMENT.md and older entries here call the reviews of the library what they were: AI audits.
  Some were described as external, independent or internal reviews. No independent professional audit has been done.
- The README is reorganised, with new images, and [docs/README.md](docs/README.md) lists all guides.
- INTEGRATION.md §1 says for iOS too that no device key may be created while a vault file exists.
- **Migrating wallets:** ANDROID.md §9 and GETTING-STARTED.md §5 say not to offer decoys, panic PINs, auto-wipe or a PIN change
  until the wallet's old PIN slot is deleted. A panic erases only the vault, so the old slot would still open the real wallet.
- ASSURANCE.md no longer says that slot keys are never stored: the real profile's encrypted slot holds the keys of the others.
  It and GETTING-STARTED.md call the equal unlock time what it is, a minimum. All examples that add a panic PIN name the
  warning and the check of the recovery phrase.
- GETTING-STARTED.md says how to encrypt SDK files with `blobKey()` (a key per file, nonces, associated data) and which copies
  of secrets the Swift and Dart snippets leave. API.md: an empty PIN is refused without the minimum time, `Wiped` also comes
  from a `Vault`, `withStorage` from two languages in one process, what `checkStorage` does not test, and that
  `profile()` does not show a save through another handle. README says that the OpenSSF badges are self-assessed and that the
  first integration is by the author.
- API.md and ASSURANCE.md say that a panic PIN whose own slot is too damaged to authenticate causes no panic wipe: v2
  returns `Corrupt`, v1 `InvalidPin`. API.md promised a wipe for every damaged panic slot; only a slot that decrypts but is malformed
  causes one. Behaviour is unchanged.
- The Swift session example no longer keeps a `Vault` after the wallet locks: every attempt builds one and wipes it. An app that
  copied the older example should do the same, because a `Vault` holds keys that allow offline guessing (INTEGRATION.md §2).
- ANDROID.md lists the R8 rule `-keepattributes RuntimeVisibleAnnotations,AnnotationDefault`, which the packages before alpha.11
  lack, for apps that do not use Android's default rule files.
- ASSURANCE.md names both places with hand-written `unsafe`, not only the allocator. ARCHITECTURE.md describes a decoy's PIN change
  as it works. SECURITY.md says that the latest release is supported besides `main`. README, GOVERNANCE.md, VALIDATION.md,
  DEVELOPMENT.md and the README of `duress-check` had outdated statements about alpha.11 and v2, the key that signs
  releases, test counts and the backup rules.
- API.md says to call `wipe()` on a Swift `Vault`, as INTEGRATION.md does, and the Swift snippets do. IOS.md says to keep one
  `MigratingWallet` per run of the app and not to bind Face ID during the move. SPEC calls the minimum attempt time a floor.
- v2: API.md says what to do when the app is killed between `create` and `upgradeToV2()`, and SPEC §5 that a damaged panic slot
  blocks a decoy's PIN change only in v1.
- The Swift unlock example in GETTING-STARTED.md wipes the `Vault`, as the Kotlin one and the README do. The checks that
  docs/AGENTS.md asks for before an integration is done include the PIN scenario and the timing check for native Android too.

### Project

- The fuzz target `vault_ops` resets its count of session PIN changes only when the primary PIN is entered. Before, a decoy or
  panic unlock reset it too, so it could not notice a vault that gives the changes back to a decoy.
- The fuzz targets `parse_inner` and `decode_slot` also try the input as it is and lengths just beside the valid ones.
  `scripts/build-android.sh` compares the whole Rust version, so a future Rust 2.0 is not refused.
- Fuzzing covers crafted v2 files: `parse_inner` parses the v2 trailer and `vault_ops` starts from forged v2 envelopes too. A property
  test in the core runs random calls on such files on stable Rust.
- The Python reference raises `UnsupportedVersion` for the version bytes 3 to 15, as SPEC §5 says, instead of `Corrupt`.
- The zeroing allocator no longer makes a `&mut [u8]` to memory that may be uninitialised, which Rust does not define. What it wipes
  is unchanged.
- `duress-check` warns about a PIN or a seed that is a field of a stored class (Room, Hive, Drift, Isar, SwiftData and
  others), about strings that name a duress feature in a Swift `CodingKey` enum or `encode(to:)`, and about a seed shown in
  a Flutter `SelectionArea` or a `UITextView`. It also sees Dart fields with an annotation on the same line, such as
  `@HiveField(0) bool isDecoy`.
- New [iOS migration example](docs/IOS.md#move-an-existing-wallet): an existing wallet moves into a vault on the first PIN
  unlock, the old copy is deleted only after a restart, and a lost device key leads to a restore. Six tests in the Swift package.
- `reference/python/write_v1.py` writes vault files from the specification alone, and the Rust tests unlock and manage them.
- The Python reference raises `Corrupt` for slot contents of the wrong length, like the Rust decoder.
- iOS demo: never creates a new device key while a vault file exists, with or without the Secure Enclave, and reports the
  missing key like the Android demo.
- Demo: "Try again" that answers late, or is tapped during a reset, no longer replaces the screen with an outdated state.
- Dart: `String` arguments (names, paths) are encoded straight into buffers that are wiped. The SDK encoder left a second
  copy in its own buffer.
- `duress-check` finds a seed in `SelectableText` after named arguments, and warns when a value called only `secret`,
  `secretBytes`, `walletSecret` or `profile.secret` goes to a plain file or preferences. Its README says what a device
  report does not prove.
- Releases: the check of the packages refuses Android, Linux and macOS dynamic libraries with data appended, a tag must be a
  well-formed version, and release notes no longer rewrite links inside code or escaped brackets.
- `duress-check` has two new warnings: `lock-file` for code that deletes the vault's lock file, and `profile-text` for a
  condition on the profile that chooses between two texts. `log-leak` warns about logging the result of an unlock. A
  `VaultConfig` with only `allowWithoutDeviceSecret: true` is one finding, not two.
- The README examples close the vault after an unexpected error (Kotlin), keep the session until the wallet locks
  (Swift) and keep the vault out of backups. API.md asks for one message for `PinInUse` and `PinChangeLimit` from
  `Session.changePin`. The demo says why its panic PIN setup must not be copied.
- Dart: isolate numbers never repeat, even after 2^31 of them.
- `duress-check` reads at most 16 MiB of a manifest, resource or project file and reports a larger one as `not-scanned`. Before,
  it read the whole file into memory.
- CI checks that the Flutter SDK it cloned by tag, or took from the cache, is at the expected commit.
- Releases: the check also refuses every file it does not expect in the Android, iOS and Dart packages, and packaging leaves
  out `.DS_Store`.
- `check_storage` no longer hangs when a storage's `store` panics on the writing thread, and names a panic in `lock` as one.
- The code comments of the library and its bindings warn about what a panic PIN does in `unlock` and `openAdmin`, about
  `minUnlockMs`, weak KDF values, auto-wipe and what `checkStorage` leaves behind. UniFFI counts comments in its checksums, so
  bindings and native libraries must come from the same build, as always.
- `duress-check` judges a device secret and `minUnlockMs` given to `copy` like those of a new `VaultConfig`, and an unrelated
  `deviceSecret =` nearby no longer excuses a config without one.
- CI: every attempt of the demo tests starts without an earlier `device.log`, and every job has a time limit.
- `duress-check` no longer takes minutes on files with thousands of calls nested in each other. A call's arguments are
  read up to 100 levels deep; a call it judges that goes deeper is a `not-scanned` warning. Real code stays far below.
- CI: line coverage of the Rust workspace must stay at 95 % or more (was 80 %). New tests cover the Dart isolate router,
  which must refuse the storage of another isolate, and the debug form of slots, which must not show secrets.
- CI: the optional iOS checks on Apple Silicon run daily and by hand, no longer on every push: often no runner was free.
- CI: the iOS checks use the JDK 21 of the runner image and download one only if it is missing. A downloaded JDK with a bad
  signature stops the job; before, it was only a warning.
- `duress-check` also warns about a numeric PIN, a private key (`privateKey`, `xprv`, …) and a passphrase in a stored class.
  `device-secret` reports a secret that is assigned after the vault was opened, only under an `if`, or to a copy that is
  dropped. `lock-file` no longer confuses variables of the same name in different functions.
- Releases: the check knows the classes of the Android package by name, and refuses static iOS libraries with members that are
  not object files or with data appended.
- `duress-check` no longer takes quadratic time on a long run of escaped quotes.
- `duress-check` has a new warning, `background-lock`, for an app in which no code reacts to the background. A hook that
  exists is not judged. With `--strict` the new warning fails the check.
- `duress-check` finds fields such as `isDecoy` in stored classes (Room, Hive, Drift, Isar, SwiftData and others),
  `minUnlockMs` lowered through a `Duration` or a condition, and a device secret made of new random bytes or a device
  identifier.
- `duress-check` reports names such as `isDecoy` in hand-written `toJson`, `toMap` and `toDictionary` methods (warning) and
  in persisted JavaScript stores (zustand `persist`, redux-persist, WatermelonDB), and warns about a PIN or seed copied to
  secure storage, a seed shown as selectable text, and names such as `stealthMode` or `emergencyPin`. With `--strict` the
  new warnings fail the check. A device secret in `EncryptedSharedPreferences` or expo-secure-store is no longer an
  error, and a PIN there is a warning instead of an error.
- `duress-check` finds a device identifier, or random bytes that are never stored, held in a variable before
  `VaultConfig(…)`, and follows file names and log messages into inherited and extension members and imported JS/TS helpers.
- `duress-check` follows a file name or log message into a helper that another Dart, Kotlin, Java or Swift file declares,
  when exactly one definition fits. In Objective-C it checks `NSUserDefaults` keys and values, and `[pin length]` in a log is
  no longer reported.
- `duress-check` reports a secret that a getter returns (`print(getPin())`), and a comparison in one argument no longer
  hides a secret in another. It does not guess the value of a constant that is assigned again, defined twice or
  shadowed by a parameter, and it reports KDF values the library refuses, `pCost` included.
- `scripts/demo-test.sh` takes a kernel lock, so two runs can no longer take over the same stale lock.
  `check_yanked.py` limits the size of an index answer, and `package-release.sh` refuses a malformed version.
- `MemoryStorage` keeps working after a thread panicked while it held the bytes.
- The demo empties the PIN field when Unlock is pressed, not when the result arrives. A refused PIN used to take a few
  milliseconds longer to show than a wallet, which could fail the demo's timing test. The library call was not affected.
- The iOS demo says that a vault made with the device-secret recipe of 0.1.0-alpha.10 or earlier cannot be opened before
  it asks for a PIN, as INTEGRATION.md §1 advises. Before, it said so only after a PIN was entered. It makes no new key
  while such a vault exists.

## 0.1.0-alpha.11 — 2026-12-24

Vault format v1 is unchanged and existing vault files open. An iOS app that copied the demo's device-secret recipe has to
read the first entry below before it updates. New in the public API: `Vault.delete()`, `Vault.wipe()`,
`Admin.blobNameOf` and the error `UnsupportedVersion`.

### Changed

- **Breaking (iOS apps that copied the demo's device-secret recipe, 0.1.0-alpha.10 or earlier):** replace it. The old
  recipe derived the secret from a point whose private part anyone can compute, so a program that can read the app's
  Keychain item data got the secret without the Secure Enclave. The new recipe uses another point and another Keychain
  account, so a vault made with the old one returns `Corrupt`; the steps for existing users are in [INTEGRATION.md
  §1](docs/INTEGRATION.md#1-device-secret-r13). The library itself is not affected.
- **Breaking:** a vault written by a newer format version returns the new error `UnsupportedVersion` instead of
  `Corrupt`. Ask the user to update the app and offer no reset.
- **Breaking:** a device secret of 32 zero bytes, which usually means that fetching it failed, is refused by `create`,
  and by `addDecoy` and `addPanic` unless `allowWithoutDeviceSecret` is set. Existing vaults still open.
- **Breaking (Dart):** `Vault`, `Session` and `Admin` can no longer be sent to another isolate or returned from
  `Isolate.run`; Dart throws an exception instead of risking a use after free. A closure that captures one by accident
  is refused too.
- **Breaking (check package):** `measureUnlockTiming` requires `shown` and `expected`. `runPinScenario` opens the
  decoy first, makes ten attempts and compares layout, messages and stored state more strictly; an empty or fully
  ignored snapshot fails.
- **Breaking for builds from source:** Android needs Rust 1.98. Older versions built a library that could not lock,
  and so not open, any vault file. The published packages are not affected; other targets keep Rust 1.89.
- **Breaking (`duress-check`):** exit code 2 when there is nothing to check (wrong or empty folder); it used to pass.
  `duress-check: ignore` counts only in a real comment, as the last words or with a list of known rules
  (`ignore[log-leak] -- reason`); any other form keeps the finding and adds an `ignore-comment` warning.
- **Breaking (`duress-check --all` and device reports):** every device needs both the PIN scenario and the timing
  check, and all lines must come from one run. Impossible numbers, duplicate keys, damaged lines, and `--run-id`
  without a report give exit code 2. A median below 750 ms is a warning.
- **Breaking with `duress-check --strict`:** app code without its platform project, a comment or string that never
  closes, and code beyond a work limit are `not-scanned` warnings. The rules find more forms of logs, settings,
  clipboard, file names, input fields and vault settings, so an app that passed may now have findings.
- `tools/duress doctor` requires Rust 1.98 for Android and cargo-ndk 4.1, and checks the targets of the active
  compiler.
- With storage implemented by the app, every write is read back (one more `load` per `store`, the same for every PIN),
  and a storage that did not keep it gives `Io`.
- `checkStorage` fails a storage whose lock covers only one instance, and reads through a second instance.
- `minUnlockMs` is limited to 30 seconds.
- The text form of `Profile` and `VaultConfig` shows sizes, not contents.
- The demo locks in the background and after two minutes without a touch, asks for each new PIN twice, refuses a panic
  PIN close to another one, keeps typed text away from autofill and the keyboard's learned words, asks before a reset
  and then deletes the device key. On Android it never generates a key while a vault exists.
- The guides describe the risks and choices around PIN prompts, biometrics, clean-up after a panic, decoy files and
  moving to a new device secret in more detail.

### Added

- `duress-check` names the platforms it found, counts what comments and options hid, shows the `notes` of device
  reports and has `--no-inline-ignore`. Its README lists known gaps.
- `Vault.delete()` deletes the vault under its lock and keeps the lock file; `Vault.wipe()` drops the keys derived
  from the device secret; `Admin.blobNameOf(id, logical)` names a decoy's files without its PIN. In Rust:
  `Vault::delete`, `Storage::delete`, `Admin::blob_name` and `StorageLock::and`.
- `restart`, `baseline` and `baselineState` for the PIN scenario check, and `notes` in its report.
- `duress-check` follows a secret held in a neutrally named variable or field (Dart, Kotlin, Swift): the PIN, the
  device secret or a value named as a seed or profile word, by assignment (`val x = pin`) or because the variable is
  later passed to `unlock`, one more step inside the same function. Logging, analytics, clipboard, preferences,
  UserDefaults and plain-file writes of such a variable, or of the PIN or device secret under its own name (bare or
  interpolated, not `pin.length`), are reported.
- `duress-check` resolves non-literal guardrail values: `minUnlockMs` and `KdfConfig` are now judged when written as
  a named constant (in the same file or defined once in another file), with digit separators, `*`, `+`, `-`, `1 << n`,
  numeric suffixes or casts; a value it cannot evaluate is still not reported.
- `duress-check` follows a file name or log message one step further inside a source file: a name returned by a helper
  function, passed as an argument into a function whose parameter reaches a file or log call (two steps), or kept in
  a field of the same class is judged like the literal at the call, in Dart, Kotlin, Java and Swift. The finding sits
  at the use and names the variable that led to it.
- `duress-check` checks the Android backup rules against the vault's path: it follows the path `Vault.withFile`
  opens from `filesDir`, `noBackupFilesDir`, `getApplicationSupportDirectory()` and the other app directories, and
  reports an error when the rules exclude other files but not the vault (a warning when part of the path is a name
  it cannot follow). Before, any `<exclude>` in a section passed.
- `duress-check` checks the iOS backup exclusion against the vault's path. It follows the path `Vault.withFile`
  opens (Swift or Dart) and every `isExcludedFromBackup` the app sets, through Swift `setResourceValues`, a Flutter
  channel call such as `invokeMethod('excludeFromBackup', dir.path)` and the callers of a helper function, and
  reports an error when no exclusion covers the vault's directory or when the flag is set on the vault file itself
  (the library replaces the file on every write, so the flag is lost). Nothing is judged while one exclusion goes
  somewhere the scan cannot follow. Before, any `isExcludedFromBackup` passed.
- `duress-check` follows the vault's path into other files: a function, property or getter that exactly one other
  Kotlin/Java, Dart or Swift file declares (`paths.vaultFile()`, `Dirs.support`) is resolved for the Android and iOS
  backup checks. Several definitions of the same name make the path a warning, not an error.
- `duress-check` also judges wallet SDK files against the backup rules and exclusions: a path built with
  `session.blobName(...)` or a database or wallet file literal (`wallet.db`, `bdk.sqlite`) is resolved like the
  vault's and reported as an `android-backup` or `ios-backup` error when a backup restored after a panic would bring
  it back (a warning when part of the path is a name the scan cannot follow).
- `duress-check` judges SDK file names held in a constant, getter or function (`val walletDb get() = "wallet.db"`,
  `static const walletDb = 'wallet.db'`, `static let walletDb = "wallet.realm"`) in the same file or one other file of
  the same language, as it judges the literal itself; several definitions make it a warning.
- `duress-check` follows the device secret one step further. A secret cleared after construction
  (`copyWith(deviceSecret: null)`, Kotlin `copy(deviceSecret = null)`, `config.deviceSecret = null` in Kotlin and
  Swift) is an error. A secret taken from a helper declared in the same file with a nullable return type, or from
  `?.`, `as?` or `try?`, with no null check, is a warning.

### Fixed

- `duress-check` no longer loses code after comments such as `image/*`, JavaScript regular expressions or nested
  strings; it scans `.mjs`, `.cjs`, `.mts`, `.cts` and shipped folders named `test` or `build`, escapes control
  characters in its output, and is several times faster on large projects.
- `Session.wipe()` and `Admin.wipe()` left the profile's keys in memory in release builds.
- A deleted lock file no longer lets an older process overwrite a new vault or undo a panic wipe.
- A vault with a lock file and one without it on the same app storage in one process no longer lose each other's
  attempts.
- A `store()` that ended in a Java `Error` or a Python `BaseException` counted as success.
- Dart: `Vault.withStorage` in a second isolate ended the process.
- More temporary copies of PINs, profiles, keys and device secrets are wiped, in the core and in the Dart and Swift
  bindings.
- `setMaxAttempts` starts a new count, so lowering the limit cannot wipe the vault because of earlier wrong PINs.
- Too little memory for Argon2id is a `Kdf` error instead of an abort.
- File storage: the directory is opened before the file is replaced, so a failure there no longer reports an error
  after the change; the lock is released explicitly and an interrupted lock call is repeated; FIFOs and other
  non-regular files are refused without blocking.
- An empty PIN is refused before any storage access.
- Android: the R8 rules keep the annotations that JNA needs. iOS: the package has a privacy manifest.
- `serde` 1.0.229, which was withdrawn, is replaced by 1.0.230.
- `Admin.changePrimaryPin` on a handle that is out of date (the main PIN was changed through another handle) no longer
  compares the new PIN with the other PINs first. It fails the same way whether or not that PIN is in use.
- The Argon2id working memory, which holds state derived from the PIN, is now wiped by the core itself. Before, it was
  wiped only by the zeroing allocator of the bindings, so Rust users of `duress-core` and builds made with
  `--no-default-features` left it in freed memory.
- `duress-check` no longer passes over what it cannot check: a source file over 2 MiB, broken layout or backup-rule
  XML, a dangling symlink, an unreadable or non-text file, an unreadable directory and a symlinked directory that leads
  outside the scanned root are reported under the new `not-scanned` warning, so `--strict` fails. A dangling symlink
  no longer stops the scan with a traceback.
- `duress-check` no longer lets one match hide unrelated gaps: the keyboard flag set in code covers only the PIN field
  that file refers to, recents protection is judged per Activity, and an iOS lifecycle hook counts only with a cover
  drawn next to it. A `pin-scenario` report with only one of the two state checks fails, and backup rules that exclude
  the vault file but not its `.tmp` and `.lock` files give a warning.

### Project

- A release needs a signed tag on `main` and finished, successful CI, Mobile and Fuzz runs. Packages are uploaded
  before the consumer tests run and checked again before publishing: CPU, platform, exported symbols, 16 KB alignment.
  Withdrawn crates fail the release and a weekly check.
- The Android demo leaves `FLAG_SECURE` off in a debuggable build started with `--ez allow_screenshots true`, so
  its screens can be captured over adb; a release build ignores the extra. `scripts/demo-test.sh` runs
  `flutter test` in the demo with a lock, so a second run at the same time stops with a message instead of breaking
  both builds.
- `tools/duress android-paths --export` prints `export ANDROID_HOME=…` and `export ANDROID_NDK_HOME=…` for the SDK
  and NDK the build uses, so `eval "$(python3 -I tools/duress android-paths --export)"` sets up a shell for the
  Kotlin JVM tests and Flutter. A missing NDK is only a note there (those need just the SDK); a missing SDK is an
  error.

## 0.1.0-alpha.10 — 2026-12-19

Vault format v1 is unchanged. The public API only adds `checkStorage` (with the `StorageCheck` record and
`CheckOutcome` enum) and `saveIfUnchanged` on `Session` and `Admin`; in Rust, `duress_core::conformance` and
`Session::save_if_unchanged`.

### Added

- `checkStorage(storage, reopen, lockPath, threads)` (Rust: `duress_core::conformance::check_storage`): conformance
  checks for storage an app implements itself — exact and binary-safe round trips, replacement, data reaching the
  location through a second instance, whole files while another thread writes, the lock, and a real vault created
  and unlocked through it. Storage that already holds data is refused before anything is written. The Dart function has no
  `threads` parameter: a Dart callback on another thread aborts the process.
- `Session.saveIfUnchanged(profile)` and `Admin.saveIfUnchanged(profile)`: save only if no other session or handle
  has saved the profile since this session last read or wrote it. Returns `false` and writes nothing otherwise; the
  session then holds the stored profile, so the app can merge and retry. `save` keeps its last-writer-wins
  behaviour. No change to the vault format.

### Fixed

- `isInitialized()` takes the same lock as every other operation, so custom storage never sees its read while
  another operation replaces the bytes. With `Vault.withFile` it now creates the empty `<path>.lock` file.
- The unlock-timing report line from `package:duress` and the Android library writes each pair's t at full
  precision. Rounded to three decimals, a t just below 4.5 read 4.500 and failed in `duress-check` although the
  run had passed on the device.
- `duress-check` treats timing pairs as unordered: a report re-encoded with sorted keys judges the same. It
  rejects a pair that compares an outcome with itself or repeats a pair, and the summary's `<` or `>=` follows
  the largest t alone.

### Project

- The Flutter demo recovers from an unlock that fails with a storage or platform error, runs reset and unlock
  one at a time, freezes the setup form while the vault is created, and scrolls on small screens. Widget tests
  cover each case. The setup form is frozen read-only rather than disabled: on Android a field that was disabled
  and enabled again dropped the next text typed into it, so a corrected value was not saved after a failed attempt.
- `scripts/gen-bindings.sh`, `build-android.sh`, `build-ios.sh` and `interop-v1.sh` read the libraries from
  Cargo's target directory, so `CARGO_TARGET_DIR` works. `build-android.sh` takes the SDK and NDK that
  `tools/duress doctor` checks (new `tools/duress android-paths`) and skips an NDK directory without
  `source.properties`.
- The Rust crate example runs as a documentation test with a device secret.

## 0.1.0-alpha.9 — 2026-12-15

Vault format v1 is unchanged. The public API only adds `Vault.withStorageAndLockFile` and, in Rust, `LockFile`.

### Added

- `Vault.withStorageAndLockFile(storage, lockPath, config)` locks app-implemented storage across
  processes (an app and its extension or widget) with a lock file every process names. In Rust,
  `LockFile` gives a custom `Storage` the same lock as `FileStorage`. See the [API notes](docs/API.md).

### Fixed

- With `--strict`, a device warning now marks that run as failed in text and JSON, matching the
  summary, Markdown and process exit status. [How to read the results](tools/duress-check/README.md#interpret-warnings-and-missing-runs).
- `tools/duress doctor` reads named version lines so numbers in startup warnings cannot satisfy
  the tool requirements.
- Corrected the throwing Swift `session.profile()` call in [Getting started](docs/GETTING-STARTED.md#43-unlock).

### Project

- [Doctor](docs/VALIDATION.md#read-a-doctor-report) now prints a suggested fix for failed checks
  and supports `--json`. CI checks the tools for each mobile platform and compiles guide examples.
- Android CI recognizes a VM service disconnect while loading a test. Explicit test failures
  take precedence over a disconnect or timeout.
- Storage tests retry a failed settings write in the original session and check the reopened vault.
- Release packages carry the full version in the staged Dart manifest. Verification streams the
  checksum inputs and names missing or unexpected assets. The [size report](docs/VALIDATION.md#read-the-size-report)
  flags growth above 10% per entry.
- Added a [validation guide](docs/VALIDATION.md) covering app reports, v1 compatibility,
  release rehearsals and package installation checks.
- Added grouped and Markdown reports to `duress-check` and environment checks with `tools/duress doctor`.
- Added four-language file exchange tests, simulated storage failures and Rust API checks against alpha.8.
- CI reports v1 benchmark results. Release rehearsals compare binary sizes and test installation
  with clean Android, Swift and Dart projects before a separate tagged release.
- Added a [Swift session example](docs/IOS.md), a compatibility test using a file produced by
  alpha.1 through alpha.8, and a local benchmark comparing v1 operations across releases.
- Release packaging now checks the finished Android, iOS and Dart archives and their checksum lists.
- GitHub release notes now include the matching changelog entry and a link to the full changelog at the release tag.

## 0.1.0-alpha.8 — 2026-12-12

The public API and vault format v1 are unchanged.

### Fixed

- A settings-only save preserves a secret updated by another session. Writes from a removed profile's old
  session fail even if a replacement uses the same slot and PIN.
- The Flutter demo validates both profiles before setup and publishes the vault only after all three PINs are ready.
- The API guide explains recovery when a write may already have taken effect despite an I/O error.

## 0.1.0-alpha.7 — 2026-12-10

**Three changes need action from some apps** (details under Changed): vaults created with Argon2id parameters
above the new bounds no longer open; `addDecoy` and `addPanic` need a device secret unless the app opts out;
Swift code needs `try` on the `Session` and `Admin` getters. The vault format stays v1.

### Security

- Every unlock attempt on a vault file that loads now writes it exactly twice — the attempt counter, then the
  result — whatever the outcome (an empty PIN is rejected, and an unreadable file reported, before any write). Before, an ordinary wrong PIN and a malformed primary or decoy slot wrote once, while an auto-wipe,
  a malformed panic slot and every successful unlock wrote twice, so anyone who could count writes or fsyncs learnt
  that an auto-wipe or another rare edge had happened. The Python reference follows the same rule
  ([SPEC §5](docs/SPEC.md) step 7). A wrong PIN costs one more file write; no action is needed from apps.
- A vault file's Argon2id parameters are now bounded by m ≤ 256 MiB, t ≤ 8, p ≤ 4 (before: 1 GiB, 64, 16). Without
  a device secret anyone can plant a vault file, and the old bounds let such a file make every unlock attempt
  allocate 1 GiB and run 64 passes — minutes, or an out-of-memory kill, on each launch. A file outside the bounds is
  `Corrupt` before any Argon2id work ([SPEC §4](docs/SPEC.md)).
- Before granting management, and before every management call, the primary slot's directory is checked against
  the file: each entry must name a distinct other slot that decrypts under its key with the declared kind. Without
  a device secret, someone who knew a decoy PIN and could replace the file could re-seal the decoy as a primary
  slot whose directory pointed at the real profile, open management with the decoy PIN and remove the real
  profile. What the check cannot stop in that mode is now stated in [SPEC §9](docs/SPEC.md) and
  [SECURITY.md](SECURITY.md); supply a device secret.
- `FileStorage` reads at most one byte past the fixed vault size, so a planted multi-gigabyte file at the vault
  path is `Corrupt` without being read into memory.
- `FileStorage` no longer reuses or follows what it finds at `<name>.tmp`: the temporary file is removed and created
  anew on every write (`create_new`, mode `0600`), so a file planted there with wider permissions no longer passes
  them on to the vault, and a symlink planted there no longer redirects the write onto another file. A symlink at
  `<name>.lock` is refused (`Io` error) instead of followed. A leftover temporary copy of the vault from a crash is
  removed by the next write. This matters on desktops and shared directories, where another local user can write
  next to the vault; the Android and iOS sandboxes already keep them out. `libc` (already in the dependency tree)
  is now a direct Unix dependency of `duress-core`, for `O_NOFOLLOW`.
- A slot plaintext must be canonical (SPEC §3.1): non-zero padding after the body, the same index twice in a
  directory or wipe list, and a panic slot that names itself as its decoy are now `Corrupt` (a malformed panic still
  fails safe). Before, up to about 4 KiB of arbitrary data in a slot's padding survived every unlock, because an
  unlock re-seals the plaintext as it is. The library never writes such slots, so existing vaults are unaffected.
  The Python reference follows the same rules; new test vector `06-dirty-padding`.
- Separate `Vault` objects on one `MemoryStorage`, or on one storage the app implements through the bindings
  (`Vault.withStorage`), are now serialised inside the process: before, only `FileStorage` locked, so two such
  vaults (for example one per thread or Flutter isolate) could interleave and lose counted failed attempts, making
  auto-wipe come late or never. All `withStorage` vaults in a process share one lock; there is still no
  cross-process lock for app storage. New public `InProcessLock` for storages implemented in Rust.
- `FileStorage` refuses a symlink at the vault path on read as well (`Io` error), as it already did for the
  temporary and lock files. A write replaces such a link rather than its target, so following it on read let a
  planted link make the vault read a file it never wrote.
- `open_admin` re-reads the vault file for every outcome, not only for the primary PIN (whose directory it checks),
  so the number of reads no longer tells a decoy, panic or wrong PIN from the primary one.
- `Vault::new` wipes the device secret it is given (and its own copy of it) once the keys are derived.
- `pin-project-lite` updated from 0.2.18, which was yanked for a soundness bug, to 0.2.19 (a dependency of the
  UniFFI runtime, used only by async exports, which the library has none of).
- Releases: the tagged commit is scanned for known vulnerabilities before anything is built, `SHA256SUMS` is now
  covered by the build provenance attestation, and the Rust toolchain of release and CI builds is pinned
  (`1.100.1`) instead of following `stable`.

### Changed
- **Vaults created with Argon2id parameters above the new bounds no longer open** (`Corrupt`). The library's
  defaults (64 MiB, 3 passes, 1 lane) and every value the documentation suggests are well inside them; an app that
  set higher values in `KdfConfig` must recreate those vaults with lower ones before upgrading.
- **`Session` and `Admin` have `wipe()`**, which wipes the open profile, its key and (for `Admin`) the vault
  directory on the Rust side at once instead of whenever the runtime finalises the object; later calls fail with
  the new error `Wiped`. To report that, `Session.profile()`, `storageKey()`, `blobKey()`, `blobName()` and the
  same `Admin` methods now throw: Kotlin, Dart and Python code is unchanged, Swift needs `try` on calls that had none.
- New `bip85MnemonicBytesFromSeed` returns the BIP-85 mnemonic as bytes the app can wipe; the `String` variant
  stays for compatibility. New `heapWipingEnabled()` tells whether the build zeroes the Rust heap (`wipe-alloc`).
- **`addDecoy` and `addPanic` now need a device secret.** On a vault opened without `deviceSecret` they fail with
  `InvalidArgument`, unless the new `VaultConfig.allowWithoutDeviceSecret` (Rust:
  `VaultOptions::allow_without_device_secret`) is set. Without a device secret the outer key is public, so a copied
  file can be guessed offline and two copies of it show whether an unlock was real, decoy, panic or wrong; decoys and
  panic PINs made that way were never deniable. Apps that pass a device secret need no change; tests and demos
  without one set the flag. Existing vaults open and are managed as before; `duress-check` reports the flag set to
  `true` as an error.
- **Changing a decoy's PIN returns `InUse` while a damaged panic slot exists** (one that decrypts but does not
  decode; only a damaged or crafted file has one). Before, the change succeeded and that panic PIN kept the old
  decoy key, so entering it later wiped the real profile and then failed with `Corrupt` instead of opening the
  decoy. Nothing is written on refusal; remove the damaged panic PIN (`profiles()` lists it without `opens`) and
  retry.
- `duress-check` has three new rules: `unlock-padding` (`minUnlockMs: 0` is an error, a literal below 750 ms a
  warning), `weak-kdf` (a `KdfConfig` literal below 64 MiB or 3 passes, warning) and `app-storage`
  (`Vault.withStorage`, warning: atomic replace, no rollback and one process are then the app's job). A wallet
  that sets these on purpose can silence the line with `// duress-check: ignore[rule]`.
- Device-secret recipes (`docs/INTEGRATION.md` §1, the demo, the instrumented test) are safe for concurrent first
  calls. Android: `DeviceSecret.get` is `@Synchronized` — generating under an existing alias replaces the Keystore
  key, so two first calls at once could leave a vault sealed to a key that no longer exists (every PIN `Corrupt`).
  iOS: creation under an `NSLock`, and `errSecDuplicateItem` from `SecItemAdd` loads the stored item instead of
  failing. New instrumented test `concurrentFirstDeviceSecretCallsAgree` and demo iOS test
  `DeviceSecretTests.concurrentFirstCallsAgree` (both fail without the synchronisation).
- The demo no longer keeps the device secret in widget state: each vault operation fetches its own copy, and both
  isolates wipe theirs when done. `deviceSecret()` now returns a copy, because the bytes a platform channel delivers
  can be read-only.
- `bip39::Mnemonic` is built with the crate's `zeroize` feature, so the BIP-85 helper's intermediate mnemonic wipes
  its word indices when dropped; the module notes now list what is still not wiped.
- Documentation: PIN length, KDF strength and `minUnlockMs` are the wallet's to choose and enforce; the library
  accepts any value its bounds allow (`docs/API.md`, `docs/INTEGRATION.md` §3). `docs/API.md` also lists the new KDF
  bounds.
- Documentation: `Corrupt` from `Session.save` or an `Admin` call can mean a stale handle rather than a damaged
  file. Offer restore or reset only when a fresh `unlock` returns `Corrupt` (`docs/API.md`, `docs/INTEGRATION.md`
  §3).

### Project

- Documentation of the limits found by two AI audits (2026-12-09 and 2026-12-10): an unlock killed
  between its two writes leaves the real profile in place ([SPEC §7](docs/SPEC.md)); what two copies of a vault
  without a device secret reveal, and the device secret as the single root of trust ([SPEC §9](docs/SPEC.md));
  BIP-85 decoys are linkable to the master seed by anyone who holds it ([INTEGRATION.md §6](docs/INTEGRATION.md));
  the README's claims about atomicity, BIP-85 and wiping are qualified.
- New tests: the iOS device-secret recipe in the demo (stable secret, concurrent first calls agree); API docs build
  with `RUSTDOCFLAGS=-D warnings` in CI.
- Release tags `v*` can no longer be deleted or moved.
- `docs/DEVELOPMENT.md`: bugs found by the audits, current test counts and timing numbers, and Argon2id timing on
  a slow desktop CPU (Intel Celeron B830: 433 ms per attempt at the defaults).

## 0.1.0-alpha.6 — 2026-12-08

### Security

- The Rust side of the bindings zeroes every heap block before freeing it, which covers UniFFI's own copies of
  PINs, secrets, settings and keys for every language (`duress-ffi`, global allocator).
- Dart: argument scratch buffers are zeroed before they are freed (a patch over the generated code until the fix
  is merged upstream in uniffi-dart).
- Fixes from two AI audits of the library, the checker and the release gate.
- Fixes from a further AI audit: Dart bindings check that the native library matches them before the
  first call (they never did); BIP-85 wipes its BIP-32 keys; Dart zeroes the UTF-8 copy of `String` arguments;
  a decoy or panic unlock no longer lowers a saturated attempt counter (SPEC §5 step 6 wording updated).
- `duress-core` forbids `unsafe` code (it had none).
- Supply chain: weekly OSV dependency scan, `--locked` cargo builds, pinned `cargo-ndk`, no persisted checkout
  credentials, release packing split from the write-scoped publish job, Gradle distribution checksums and
  dependency verification for the Android library.
- Every release also ships its signed build-provenance bundle as a release file
  (`duress-vault-<version>.intoto.jsonl`), so it can be checked offline with
  `gh attestation verify --bundle`.

### Project

- Governance, roles and continuity ([GOVERNANCE.md](GOVERNANCE.md)), a [code of conduct](CODE_OF_CONDUCT.md),
  an [architecture](docs/ARCHITECTURE.md) overview, an [assurance case](docs/ASSURANCE.md), a 12-month roadmap with
  non-goals, coding standards per language and notes on reproducible builds (docs/DEVELOPMENT.md).
- CI: line coverage of the Rust workspace must stay at 80 % or more (92.8 %; new Rust tests of the FFI layer);
  Dart formatting and `dart analyze --fatal-infos`; the OSV scan reads each lockfile's own `osv-scanner.toml`, as
  OpenSSF Scorecard does.
- Every change to `main` goes through a pull request.
- CI: the Android demo is retried only when the emulator connection fails, after adb has recovered; the timing
  test's unpadded control run takes 200 samples, so it reliably sees the leak it must see.
- OpenSSF Best Practices silver and OpenSSF Baseline level 1.

### Fixed

- Dart bindings: diagnostic messages printed `\$name` instead of the value (uniffi-dart template escaping).
- Report lines of the PIN scenario and timing check: the docs promised they "never contain PINs"; they contain no
  PIN values but do name the PIN roles, so they are now documented as test-vault-only artifacts.
- Integration checker: a regular expression backtracked exponentially on long `a . b . c` chains, so a crafted
  source file could hang the scan (found by CodeQL).
- Build-time dependency `serde_json` updated to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650; not used by the
  library or the released packages).

### Added

- PIN scenario (Dart and Kotlin): `ignoreStateKeys` leaves keys that change on their own, such as timestamps, out of
  the app-state comparison.
- OpenSSF Scorecard and CodeQL analysis in CI; Dependabot; CI validates the Gradle wrapper jar.
- Integration checker: PIN and seed fields in Jetpack Compose and SwiftUI (keyboard learning, autocorrect).
- Android benchmark for the latency of a hardware-backed HMAC (StrongBox / TEE).

### Changed

- README rewritten; every guide starts with who it is for and what it gives. Demo screenshots retaken on the iOS
  simulator.
- The Apache-2.0 license text is now in `LICENSE` (packages still ship `LICENSE-MIT` and `LICENSE-APACHE`).

## 0.1.0-alpha.5 — 2026-12-05

### Fixed

- A damaged panic slot no longer blocks profile management: it is listed with no PINs, skipped, and can be removed
  (`profiles`, `remove`, `changeProfilePin`).

### Changed

- The release gate also requires the fuzz workflow to pass on the tagged commit.
- Guidance: keep small per-profile state inside the profile's `settings`, write nothing on unlock alone, turn the
  phone off before a checkpoint (INTEGRATION.md, GETTING-STARTED.md, ANDROID.md).

## 0.1.0-alpha.4 — 2026-12-05

### Security

- A panic slot that decrypts but does not decode now wipes every other slot before returning `Corrupt` (before,
  nothing was wiped). New test vector `05-malformed-panic`.
- The vault and lock files are created with mode 0600.
- BIP-85 derivation from a seed requires exactly 64 bytes.

### Added

- PIN scenario and timing check for Kotlin (`io.duress.check`, shipped in the AAR).
- R8 consumer rules in the AAR; Android walk-through (`docs/ANDROID.md`) and instructions for coding agents
  (`docs/AGENTS.md`).

### Changed

- The integration checker judges names by their value, resolves string constants and no longer flags "hidden" on
  its own.
- Timing tests in Rust and Dart crop stalled measurements before Welch's t, so stalls on shared CI runners do not
  cause false failures.

## 0.1.0-alpha.3 — 2026-12-02

### Added

- Integration checker for wallets, in three parts joined into one pass/fail report (`duress_check.py --all`):
  a static scan of the app's source for leaks outside the vault, an end-to-end PIN scenario that drives the app's
  own unlock, and an app-level unlock timing test.

### Fixed

- Dart: the generated bindings leaked native scratch memory (copies of PINs stayed on the native heap) and Rust
  buffers; uniffi-dart is pinned to a version that fixes this upstream.
- Welch's t returned 0 for two constant samples with different means, so completely separated outcomes passed; the
  checker accepted NaN as a passing value.
- The Python reference reader overflowed the attempt counter at 2³²−1 where Rust saturates; the SPEC now says
  saturating.
- Demo: errors while getting the device secret or creating the vault are shown with a retry.

## 0.1.0-alpha.2 — 2026-12-01

### Added

- iOS simulator support on Intel Macs (the XCFramework now has both simulator architectures).
- Statistical timing test: unlock time does not reveal which outcome happened.
- Guides for wallet developers and a roadmap.

## 0.1.0-alpha.1 — 2026-12-01

First pre-release.

- Rust core: one vault file with real, duress (decoy) and panic PINs, indistinguishable outcomes, fixed file size,
  attempt counter with auto-wipe, cross-process file lock, BIP-85 decoy seeds.
- Bindings for Kotlin (Android AAR), Swift (iOS package) and Dart/Flutter (with prebuilt libraries), plus Python.
- File format specification (`docs/SPEC.md`, v0.1 draft), test vectors and an independent Python reader.
- Fuzzing (cargo-fuzz), Flutter demo tested end to end on Android and iOS.
- Release packages with SHA256SUMS and build provenance attestations.
