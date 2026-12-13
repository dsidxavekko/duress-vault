# Integrating into an existing native Android wallet — step by step

> **For:** teams with a native Kotlin wallet that already has a PIN, a seed store and maybe its own decoy.
> **You get:** the order of work, with a check at the end of every step.

Written from the first integration into a real app (Gallium, a native Android wallet with a decoy wallet of its
own). [GETTING-STARTED.md](GETTING-STARTED.md) shows the calls; for coding agents the same plan, with rules and stop
points, is in [AGENTS.md](AGENTS.md).

**Steps:** [0. Read the app](#0-before-you-write-code-read-the-app) · [1. Add the library](#1-add-the-library) ·
[2. Device secret](#2-device-secret-and-vault-file) · [3. Slots](#3-decide-what-goes-into-each-slot) ·
[4. PIN class](#4-replace-the-pin-class-keep-the-interface) · [5. Files outside](#5-per-wallet-files-outside-the-vault) ·
[6. Biometrics](#6-biometrics) · [7. UI](#7-what-changes-in-the-ui) · [8. Signing](#8-signing) ·
[9. Existing users](#9-existing-users) · [10. Tests](#10-tests-and-checks)

## 0. Before you write code: read the app

Find these in the wallet and write them down. Every later step depends on them.

| Question | Where it usually is | Why it matters |
| --- | --- | --- |
| Which interface does the UI call to check a PIN, unlock, read the seed for signing, change the PIN? | a `SeedVault`/`KeyStore`/`Auth` class in a data module | You replace its implementation, not the screens |
| Is there already a decoy or hidden wallet? How does the app know which one is open? | an enum like `WalletProfile`, a "current profile" holder | The vault never says which profile opened; the app must learn it from the slot's own settings |
| Which files, preferences and Keystore keys belong to one wallet? | a "paths" helper, DataStore names, Keystore aliases | Each of them is a possible leak outside the vault |
| What runs while the app is locked? | widget, push/alerts, scheduled work (`WorkManager`) | Data read while locked cannot be locked behind a PIN (step 5) |
| How are wrong PINs limited? | attempt counter, pauses | The library counts but has no time-based lockout (SPEC §10.2) |
| Does the release build shrink code with R8? | `isMinifyEnabled = true` | JNA needs keep rules (step 1) |
| Existing users? | anything already installed | They need a migration (step 9) |

## 1. Add the library

Download `duress-android-<version>.aar` from the release and check it:

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify duress-android-<version>.aar --repo dsidxavekko/duress-vault
```

Put it into the module that holds your seed store (for example `core/data/libs/`) and add JNA:

```kotlin
dependencies {
    implementation(files("libs/duress-android-<version>.aar"))
    implementation("net.java.dev.jna:jna:5.19.1") { artifact { type = "aar" } }
}
```

- **Gradle dependency verification** (`gradle/verification-metadata.xml`): record JNA with
  `./gradlew --write-verification-metadata sha256 <any task>` and review the diff: it should add only
  `net.java.dev.jna:jna`.
- **R8.** The AAR carries these rules from `v0.1.0-alpha.4`. With `alpha.3` or older add them to the app's
  `proguard-rules.pro` yourself, or the release build crashes while the debug build works:

  ```
  -keep class com.sun.jna.** { *; }
  -keepclassmembers class * extends com.sun.jna.** { public *; }
  -keep class uniffi.duress_ffi.** { *; }
  -dontwarn java.awt.**
  ```

- Your own dependency review or allow-list (if the app has one) gets JNA as a new entry.

**Check:** the module compiles; the release build (`assembleRelease` with R8) starts and unlocks.

## 2. Device secret and vault file

Use the Keystore HMAC recipe from [INTEGRATION.md §1](INTEGRATION.md#1-device-secret-r13) with a neutral alias. If
the phone has StrongBox but the StrongBox has no HMAC-SHA256, key generation throws `ProviderException`: fall back
to the TEE.

```kotlin
internal object DeviceSecret {
    fun get(context: Context): ByteArray { /* INTEGRATION.md §1 */ }
}

private val vault: Vault by lazy {   // lazy: the Keystore call stays off app start-up
    Vault.withFile(File(File(context.noBackupFilesDir, "s").apply { mkdirs() }, "c7").path,
        VaultConfig(deviceSecret = DeviceSecret.get(context)))
}
```

- `noBackupFilesDir` keeps the file out of Auto Backup and device-to-device transfer. If the app's backup rules
  still include `no_backup` somewhere, fix them (INTEGRATION.md §4).
- The library keeps a lock file next to the vault (`c7.lock`). Expect it in file listings and tests.
- "Is there a wallet?" can be answered from the app's own seed files plus `vaultFile.exists()`; there is no need to
  touch the Keystore on the main thread.

**Check:** the vault file appears on first wallet creation, whether or not a decoy is ever set up.

## 3. Decide what goes into each slot

A slot holds `secret` and `settings`, together at most 3,948 bytes.

| Profile | `secret` | `settings` |
| --- | --- | --- |
| Real wallet | the seed, or the random key that encrypts the app's existing seed file | `{"k":"r", …}` plus what the real wallet needs to know about its decoys: their ids and addresses |
| Decoy | the decoy's seed itself | `{"k":"d","a":"<address>"}` |

- **The app learns which wallet opened from the slot's own settings.** `Session` never says it (by design), so put
  a kind marker inside `settings`. It is encrypted with the slot, so it reveals nothing on disk.
- **Keep decoy bookkeeping in the real slot.** "Is there a decoy, what is its id and address" belongs in the real
  profile's settings, not in a preference file.
- **Keeping the existing seed file for the real wallet is fine** if its key goes into the slot and its old PIN slot
  is deleted. This keeps biometrics and migration simple (the old biometric slot wraps the same key).
- **Decoys should leave no file of their own.** Put the decoy's seed and address into its slot.

**Check:** the vault file has the same size with and without a decoy (it has four fixed slots).

## 4. Replace the PIN class, keep the interface

Write one class behind the app's existing interface. The screens do not change.

| App call | Library call | Notes |
| --- | --- | --- |
| lock-screen unlock | `vault.unlock(pin)` → read `settings` → make that profile active | One call whatever the PIN; never try "real first, then decoy" yourself |
| check the PIN of the open wallet (signing, settings) | `vault.unlock(pin)`, then compare the opened kind with the open wallet | Another wallet's PIN must count as a wrong PIN |
| read the seed for signing | as above, then the seed from that slot | Every signature costs one unlock (≥ 750 ms) |
| change the real PIN | `vault.openAdmin(old).changePrimaryPin(new)` | |
| set up / change / remove a decoy | `openAdmin(realPin)` → `addDecoy` / `changeProfilePin` / `remove`, then rewrite the real slot's settings | Use the profile id from `Admin.profiles()` |
| Reject a duplicate PIN | Handle `PinInUse` from the add or change call | Never probe with `unlock`. It can trigger panic or advance the counter. |

- Run every vault call off the main thread (Argon2id 64 MiB, padded to 750 ms).
- Pass PINs as ASCII `ByteArray` and wipe the array in `finally`.
- Close `Session` and `Admin` (`use { }`) when you are done with them. Keep only the open decoy's session, for its
  file names (step 5).
- **In v1 a decoy cannot change its own PIN.** Only `Admin` changes PINs, and `Admin` needs the real PIN. If the decoy's
  settings screen offers "Change PIN", it will fail there; decide how that looks (a generic error is the least
  suspicious). See [Known gaps](#known-gaps).
- Keep the app's own wrong-PIN pauses if it has them, as long as one counter covers all profiles.

**Check:** real PIN → real wallet; decoy PIN → decoy; wrong PIN → the same "wrong PIN" path; after a restart the
same again; a decoy PIN inside the real wallet's "confirm PIN" is rejected like a wrong one.

## 5. Per-wallet files outside the vault

Every file, DataStore and Keystore key that belongs to one wallet is a possible leak (`w2/`, `_2`, `decoy.db`).

- **Decoy files:** name them with `session.blobName(logical)` and encrypt them with a key derived from
  `session.blobKey()` (for example HMAC-SHA256 of the blob key and the logical name, then AES-GCM). Put them next to
  the vault. Without the decoy's PIN nobody can tell which files are its, or read them. Removing the decoy deletes
  every 32-hex name.
- **Small per-wallet preferences go into the slot's `settings`, not a DataStore per decoy.** A decoy's DataStore
  file appears the first time the decoy saves anything (a reminder date, "this screen was opened"), so two copies of
  the app's data, before and after, show that a second wallet was used. If a decoy must have a DataStore of its own
  (more than fits in `settings`), name it `session.blobName("datastore/<name>")`; DataStore contents are not
  encrypted, so keep anything sensitive out of them.
- **Write nothing on unlock alone.** In the first integration, Home started a "backup reminder" clock for whichever
  wallet opened, so the decoy's very first unlock created its settings file; the PIN scenario caught it. Guard such
  writes to the real wallet, or keep them in `settings`.
- **The real wallet's files that the locked app reads** (widget balance, alert state, scheduled-transfer reminders,
  the address shown before unlock) cannot be keyed by the vault. Keep their existing names and Keystore keys, and
  turn those features off inside decoys (Gallium already did). This is a conscious trade-off, see
  [Known gaps](#known-gaps).
- Do not create per-profile Keystore aliases. One neutral key for the device secret, plus whatever the real wallet
  already had.

**Check:** with a decoy set up, `adb shell run-as <app> ls -R` shows the same names as without one, except 32-hex
files next to the vault and in `datastore/`. Run the static scan (step 10).

## 6. Biometrics

- A fingerprint opens one profile only, and can be forced. Keep the existing biometric slot for the real wallet
  only, delete it when a decoy is created, and do not offer biometrics while a decoy exists (INTEGRATION.md §3).
- After a biometric unlock the app has not seen the vault, so it cannot know whether a decoy exists. Rely on the
  invariant "a biometric slot exists only while there is no decoy".
- Enabling biometrics needs the PIN: unlock the vault there and re-check that no decoy exists.

## 7. What changes in the UI

Usually only two things:

- The decoy screen of an existing app may need one new message (for example after a migration, step 9).
- Do not add anything that differs between profiles before the wallet screen is shown (no "loading decoy…").

Keyboards: a PIN pad drawn by the app needs nothing. A system-keyboard field for a PIN, password or seed must turn
off personalised learning. In XML layouts that is `android:imeOptions="flagNoPersonalizedLearning"`; Jetpack Compose
never sets the flag, whatever the `KeyboardOptions`, so wrap such fields in the `InterceptPlatformTextInput`
interceptor from [INTEGRATION.md §3](INTEGRATION.md). The checker's `pin-keyboard` rule reports both. Gallium's
cloud-backup password fields were the first fields it caught.

## 8. Signing

Read the seed through the vault for every signature, as the app did before. The extra ~750 ms is the price of
equal timing; do not cache the seed to avoid it.

## 9. Existing users

Move the real wallet on the **first PIN unlock** after the update: open the old PIN slot with the typed PIN, create
the vault with that PIN and the wallet key, then delete the old PIN slot and its Keystore key.

- A biometric unlock does not move anything (no PIN is typed). Move on the next PIN entry instead, including the PIN
  asked for by signing or settings: every path that takes the real PIN should call the same "migrate if needed"
  step.
- **An old decoy cannot be moved automatically:** that needs the real PIN and the decoy PIN at the same time. Choose
  one, and tell the user:
  - delete it during the move, and ask the user to set it up again (Gallium's choice: a beta with few users; the
    user still has the decoy's recovery phrase);
  - or keep the old decoy working through the old code until the user re-enters both PINs in the decoy settings.
    Safer for many users, but the unlock path then does two different things and needs its own timing check.
- If creating the vault fails, delete the half-written vault and keep the old slot: the move is retried next time.

**Check:** an instrumented test that installs the old format (old real slot + old decoy), unlocks with the decoy
PIN (nothing changes), then with the real PIN (moved; old files and keys gone), then restarts.

## 10. Tests and checks

- **Instrumented tests** (`connectedDebugAndroidTest`) for the vault class: the native library does not load in
  JVM/Robolectric tests. Cover the four outcomes, restarts, attempt counting across profiles, decoy setup, PIN
  changes, removal, the migration, and "a decoy leaves no file of its own".
- **JVM tests** for per-wallet stores: give the paths helper a fake decoy storage (a hash for names, a fixed key)
  instead of a vault session.
- **Static scan:** `python3 tools/duress-check/duress_check.py <app root>` from this repository. It reports profile
  names in files, keys and preferences. A word that only an identifier carries (`decoyStorage()`, a constant
  defined outside the scanned sources) is a warning: check the value and mark it with an inline ignore rather than
  renaming working code. "hidden" alone (a hidden balance, hidden tokens) is not reported.
- **On a device:** real, decoy and wrong PIN; restart; remove the decoy; `ls -R` of the app's data before and after.
  Script the PIN scenario and the timing check with `io.duress.check` (below), as the Flutter demo does with
  `package:duress`.

## Scripted checks in instrumented tests

The AAR carries the PIN scenario and the app-level timing check in plain Kotlin (`io.duress.check`, the twins of
`package:duress/pin_scenario.dart` and `timing_check.dart`, same checks and report format). Drive the app's own UI
from an instrumented test and print the report lines:

```kotlin
val runId = InstrumentationRegistry.getArguments().getString("duressCheckRunId")
val scenario = runPinScenario(
    realPin = REAL, duressPin = DURESS, panicPin = PANIC,
    unlock = { pin -> enterPin(pin); describeScreen() },  // ScenarioScreen(wallet, layout without profile data, message)
    lock = { lockWallet() },
    persistentState = { prefsAndFileSizes() },           // required by duress_check.py --all
    ignoreStateKeys = listOf("pref:*_at"),               // values that change on their own; never the open profile
)
Log.i("DuressCheck", scenario.toReportLine(device = "android", runId = runId))
val timing = measureUnlockTiming(
    pins = linkedMapOf("real" to REAL, "duress" to DURESS, "panic" to PANIC, "wrong" to "999999"),
    reset = { restoreTestVault(); showLockScreen() },
    unlock = { pin -> enterPinAndWaitForResult(pin) },
)
Log.i("DuressCheck", timing.toReportLine(device = "android", runId = runId))
assertTrue(scenario.format(), scenario.passed)
assertTrue(timing.format(), timing.passed)
```

```bash
RUN_ID=$(date +%s)-$RANDOM
adb logcat -c
./gradlew :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.duressCheckRunId=$RUN_ID
adb logcat -d -s DuressCheck > device.log
python3 tools/duress-check/duress_check.py --all --run-id $RUN_ID --device-report device.log .
```

`layout` must hold no profile data (view classes and ids, not texts), `wallet` exactly the profile data. Both checks
run on a test vault: the scenario performs a panic, and the timing check needs `reset` to restore the vault before
every sample.

What the first run inside a real app (Gallium, Jetpack Compose) taught:

- **Do not start the app with `ActivityScenario.launch`** if it keeps the splash screen up until its first
  composition. The launch waits for the main thread to go idle, while Compose's test clock runs that composition
  only once the test waits on Compose: a deadlock. Start the activity with a plain intent and wait for the lock
  screen with `composeTestRule.waitUntil`.
- **Decide "opened" from the merged semantics tree.** An app that clears the semantics of its content under the
  lock (as it should) still has those nodes in the unmerged tree, so a lookup there sees Home while the lock screen
  is up. In the merged tree Home appears the moment the PIN is accepted, before the lock screen fades: the right end
  point for the timing check.
- **Let the screen settle before taking `layout`.** A balance from the network still loading in one wallet and
  loaded in the other is not a leak; wait until spinners and skeletons are gone.
- **Wrong-PIN counters.** If the message counts the tries left, compare it with the digits masked: the count depends
  on the order of the tries, not on which PIN was typed.
- **Leave out files that the system writes on its own schedule** (`files/profileInstalled` from
  androidx.profileinstaller) from `persistentState`; keep everything the app writes. Timestamps the app writes
  itself (`login_at`, a security log) stay in the snapshot and go in `ignoreStateKeys`, so the check still sees
  every other key.
- Use `am instrument` rather than `connectedAndroidTest` on a shared emulator: the Gradle task uninstalls the app for
  every user on the device afterwards.

## Known gaps

What this integration does not cover yet, and why:

- **Panic PIN.** After a panic the real slot is wiped, but files the locked app needs (the real address, history,
  contacts) are still readable with the app's Keystore keys. A panic PIN is only honest once those files are keyed
  by the vault, which means giving up widget and alert features for the real wallet while it is locked, or keeping
  only harmless data there. Decide this with the product owner before offering panic PINs.
- **Background features of the real wallet** (widget, alerts, scheduled reminders) keep data outside the vault. A
  forensic examination of the phone sees that a wallet exists; what the vault hides is whether there is a second
  one and which PIN opens which.
- **A decoy cannot change its own PIN** (step 4). This is a limit of format v1, not a missing call: the decoy's key is
  also held by the real profile's directory and by panic PINs, which a decoy session cannot update (SPEC §10.5).
  The [v2 preview](API.md#experimental-v2) adds `Session.changePin` after migration. Alpha.8 has no such call.
