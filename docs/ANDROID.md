# Integrating into an existing native Android wallet — step by step

[← All documentation](README.md)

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
TAG=v0.1.0-alpha.11
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify "duress-android-${TAG#v}.aar" --repo dsidxavekko/duress-vault --source-ref "refs/tags/$TAG" \
  --signer-workflow dsidxavekko/duress-vault/.github/workflows/release.yml
```

Without `--source-ref` the last command also accepts an older release that is offered as a newer one.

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
- **R8.** The AAR carries these rules from `v0.1.0-alpha.11`. `alpha.4` to `alpha.10` lack the `-keepattributes` line, which
  matters if the app does not use Android's default rule files, and `alpha.3` or older carry none. With those add them to
  the app's `proguard-rules.pro` yourself, or the release build crashes while the debug build works:

  ```
  -keep class com.sun.jna.** { *; }
  -keepclassmembers class * extends com.sun.jna.** { public *; }
  -keep class uniffi.duress_ffi.** { *; }
  -keepattributes RuntimeVisibleAnnotations,AnnotationDefault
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
    fun get(vaultFile: File): ByteArray { /* INTEGRATION.md §1 */ }
}

private val vaultFile get() = File(File(context.noBackupFilesDir, "s").apply { mkdirs() }, "c7")

// One Vault per operation, never on the main thread. A Vault that lives on while the wallet is locked keeps keys that
// allow offline guessing (INTEGRATION.md §2). A Session returned from here keeps working after close().
private fun <T> withVault(work: (Vault) -> T): T {
    val file = vaultFile
    val secret = DeviceSecret.get(file)
    val vault = try {
        Vault.withFile(file.path, VaultConfig(deviceSecret = secret))
    } finally {
        secret.fill(0)
    }
    try {
        return work(vault)
    } finally {
        vault.close()
    }
}
```

- **Never generate the key while the vault file exists**, and do not use `containsAlias` to decide: it also returns
  `false` when the Keystore call itself failed. One passing error would replace the key, and every PIN would then give
  `Corrupt` for good.
- Only `KeyPermanentlyInvalidatedException`, or a key that is still missing after a restart of the phone while the file
  exists, means that the vault is lost. For every other exception, `UnrecoverableKeyException` included, show "Try
  again, or restart the phone", keep the file and offer no reset.
- `noBackupFilesDir` keeps the file out of Auto Backup and device-to-device transfer. If the app's backup rules
  still include `no_backup` somewhere, fix them (INTEGRATION.md §4).
- The library keeps a lock file next to the vault (`c7.lock`) and writes through `c7.tmp`. Expect them in file
  listings and tests, use neither name yourself, and never delete `c7.lock`, not even in a reset.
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
  a kind marker inside `settings`. It is encrypted with the slot, so it reveals nothing on disk. Use it to find the
  wallet's data, never to show, hide or refuse something in the UI. The only exceptions are messages that only the
  owner can see, in the real wallet.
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
| check the PIN of the open wallet (signing, settings) | `vault.unlock(pin)`, then compare the opened profile with the open one | **A panic PIN typed here wipes the real wallet.** If any other profile opened, wipe both sessions and go to the lock screen, whichever PIN it was; never say "wrong PIN" and stay ([INTEGRATION.md §3](INTEGRATION.md#3-ui-behaviour-r14)) |
| read the seed for signing | as above, then the seed from that slot | Every signature costs one unlock (≥ 750 ms) |
| change the real PIN | `vault.openAdmin(old).changePrimaryPin(new)` | A management function: it fails for a decoy (see below) |
| set up / change / remove a decoy | `openAdmin(realPin)` → `addDecoy` / `changeProfilePin` / `remove`, then rewrite the real slot's settings | Lock the open wallet first. The screen itself reveals a decoy unless you follow [GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong) |
| add a panic PIN | `openAdmin(realPin)` → `addPanic` | Only after the backup warning and a check of some recovery phrase words (INTEGRATION.md §6); refuse a PIN that is a typing error away from the real or a decoy PIN (INTEGRATION.md §3) |
| "is this PIN used by the other wallet?" | none: `addDecoy`, `addPanic` and the PIN changes return `PinInUse` | Do not try the PIN with `unlock`: it could be a panic PIN |

- Run every vault call off the main thread (Argon2id 64 MiB, padded to 750 ms).
- Pass PINs as ASCII `ByteArray` and wipe the array in `finally`.
- `wipe()` every `Session` and `Admin` when you are done with it. If the app keeps a session while the wallet is open,
  for its file names (step 5), it does so for every profile, and wipes it when the app locks.
- **In v1 a decoy cannot change its own PIN.** Only `Admin` changes PINs, and `Admin` needs the real PIN. A "Change
  PIN" that works in a wallet without a decoy and fails in a decoy reveals the decoy, however the error is worded. Treat it as a
  management function ([GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong)). See
  [Known gaps](#known-gaps).
- Keep the app's own wrong-PIN pauses if it has them, as long as one counter covers all profiles.

**Check:** real PIN → real wallet; decoy PIN → decoy; wrong PIN → the same "wrong PIN" path; after a restart the
same again; a decoy PIN and a panic PIN inside the real wallet's "confirm PIN" both end on the lock screen, and after
the panic PIN the real PIN is a wrong PIN.

## 5. Per-wallet files outside the vault

Every file, DataStore and Keystore key that belongs to one wallet is a possible leak (`w2/`, `_2`, `decoy.db`).

- **Decoy files:** name them with `session.blobName(logical)` and encrypt them with a key derived from
  `session.blobKey()` (for example HMAC-SHA256 of the blob key and the logical name, then AES-GCM). Put them next to
  the vault. Without the decoy's PIN nobody can read them or tell whose they are, but their number shows how many
  profiles have files. **When you remove a decoy, delete only its own files:** before `remove`, compute
  `admin.blobNameOf(id, logical)` for each logical name the app uses. Never delete "every 32-hex name", or every name that
  the open session does not know: other decoys and the real wallet use such names too.
- **Small per-wallet preferences go into the slot's `settings`, not a DataStore per decoy.** A decoy's DataStore
  file appears the first time the decoy saves anything (a reminder date, "this screen was opened"), so two copies of
  the app's data, before and after, show that a second wallet was used. If a decoy must have a DataStore of its own
  (more than fits in `settings`), name it `session.blobName("datastore/<name>")`; DataStore contents are not
  encrypted, so keep anything sensitive out of them.
- **Write nothing on unlock alone.** In the first integration, Home started a "backup reminder" clock for whichever
  wallet opened, so the decoy's very first unlock created its settings file; the PIN scenario caught it. Keep
  such state in `settings`, and write it only after the person did something.
- **Files that the locked app reads** (widget balance, alert state, scheduled-transfer reminders, the address shown
  before unlock) cannot be keyed by the vault. Do not turn those features off only inside decoys: a wallet that has no
  widget and no alerts, unlike every other install, is a decoy, and a widget that still shows the real balance is worse.
  Offer them in every profile, and let them show nothing about any profile while the app is locked, for every user (for
  example "Open the app to see your balance"). Then the locked app needs no such files. If you decide to keep the data
  readable, see [Known gaps](#known-gaps) for what that gives away.
- Do not create per-profile Keystore aliases. One neutral key for the device secret, plus whatever the real wallet
  already had.

**Check:** with a decoy set up, `adb shell run-as <app> ls -R` shows the same names as without one, except 32-hex
files next to the vault and in `datastore/`. That exception is itself visible: if the real wallet has no 32-hex files,
such files show that a decoy exists. Only a decoy that keeps everything in `settings` passes with no exception. Run the
static scan (step 10).

## 6. Biometrics

- A fingerprint opens one profile only, and can be forced. Anyone can install your app and see that it offers
  fingerprint unlock, so a switch that is missing or refuses only while a decoy exists reveals the decoy. Offer the same
  switch with the same result in every profile, or no biometrics at all (INTEGRATION.md §3).
- **Bind it to the profile that is open when it is switched on.** Keep that profile's PIN, padded to a fixed length and
  encrypted with a Keystore key that needs the fingerprint, under one neutral name, and pass it to `vault.unlock`. The
  biometric unlock then takes the same path and the same time as a typed PIN.
- **When the owner creates a decoy** and the fingerprint opens the real wallet, make it open the decoy and tell the owner.
  Keep this order: delete the stored PIN, and an older biometric slot that wraps the real wallet's key directly (its
  Keystore key and the wrapped data); check that they are gone; call `addDecoy`; store the decoy's PIN. If a deletion
  fails, add no decoy and say why: the owner is in the management screen, so nobody else sees it. In the other order a
  failed deletion leaves a decoy next to a fingerprint that still opens the real wallet. If a later step fails, biometrics
  are only off.
- **Only the real wallet may refuse the switch, and only while a decoy exists** (it knows from its own `settings`,
  step 3). Nobody but the owner sees that refusal. In a decoy the switch works.
- Switching it on needs the PIN: use the in-app prompt rule of step 4. Replace or delete the stored PIN when that
  profile's PIN changes or the profile is removed.

**Check:** the settings of a fresh install without a decoy and of a decoy are identical, and the fingerprint can be
switched on in both.

## 7. What changes in the UI

Usually only two things:

- The decoy screen of an existing app may need one new message (for example after a migration, step 9).
- Do not add anything that differs between profiles before the wallet screen is shown (no "loading decoy…").

One thing must be there if it is not yet: **the app locks when it goes to the background** (`onStop`, or
`ProcessLifecycleOwner` for the whole app) and after an idle time. Wipe the session, clear the screens and typed digits,
and throw away the result of an unlock that is still running. Not `onPause`: a system dialog, such as the fingerprint
prompt, triggers that too.

Keyboards: a PIN pad drawn by the app needs nothing. A system-keyboard field for a PIN, password or seed must turn
off personalised learning. In XML layouts that is `android:imeOptions="flagNoPersonalizedLearning"`; Jetpack Compose
never sets the flag, whatever the `KeyboardOptions`, so wrap such fields in the `InterceptPlatformTextInput`
interceptor from [INTEGRATION.md §3](INTEGRATION.md). The checker's `pin-keyboard` rule reports both. Gallium's
cloud-backup password fields were the first fields it caught.

## 8. Signing

Read the seed through the vault for every signature, as the app did before. The extra ~750 ms is the price of
equal timing; do not cache the seed to avoid it. If the PIN typed for a signature opens another profile, sign nothing
and go to the lock screen (step 4).

## 9. Existing users

Move the real wallet on the **first PIN unlock** after the update: open the old PIN slot with the typed PIN, and create
the vault with that PIN and the wallet key. Then prove that the new vault opens: fetch the device secret again, unlock
through a new `Vault` with the same PIN and compare the secret. Only then delete the old PIN slot and its Keystore key;
better still, after the first successful unlock that follows a restart of the app.

**While the old PIN slot exists, a panic PIN does not protect the real wallet.** The panic and auto-wipe erase only the
vault; the old slot still opens the real wallet with the real PIN. So until the old slot and its Keystore key are deleted:

- do not let the user add a decoy or a panic PIN, or turn on auto-wipe;
- do not change the PIN or bind biometrics again: the old slot would keep the old PIN;
- finish the deletion before opening any of these screens, and check that the slot and the key are really gone. If the
  deletion fails, keep the screens closed and try again at the next PIN unlock. The text must be the same for everyone,
  for example "Finishing an update, try again after the next unlock".

- A biometric unlock does not move anything (no PIN is typed). Move on the next PIN entry instead, including the PIN
  asked for by signing or settings: every path that takes the real PIN should call the same "migrate if needed"
  step.
- **An old decoy cannot be moved automatically:** that needs the real PIN and the decoy PIN at the same time. Choose
  one, and tell the user:
  - delete it during the move, and ask the user to set it up again (Gallium's choice: a beta with few users; the
    user still has the decoy's recovery phrase);
  - or keep the old decoy working through the old code until the user re-enters both PINs in the decoy settings.
    Safer for many users, but the unlock path then does two different things and needs its own timing check.
- If creating the vault fails, keep the old slot and retry the move next time. `create` replaces the file in one step,
  so there is no half-written vault to clean up. Never delete the file on `AlreadyInitialized`: a vault exists, so try
  to unlock it with the typed PIN and continue from there. Nor on a Keystore error (step 2).

**Check:** an instrumented test that installs the old format (old real slot + old decoy), unlocks with the decoy
PIN (nothing changes), then with the real PIN (moved; old files and keys gone), then restarts. A second test stops the
app between creating the vault and deleting the old slot; the wallet must open after the restart, and adding a panic PIN
must stay impossible until the old slot is gone.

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
    unlock = { pin -> enterPin(pin); confirmAndWaitForResult(); describeScreen() },  // ScenarioScreen(wallet, layout without profile data, message, settings such as the currency)
    lock = { lockWallet() },
    persistentState = { prefsAndFileHashes() },          // names, sizes, hashes; required by duress_check.py --all
    restart = { restartApp() },
    ignoreStateKeys = listOf("pref:*_at"),               // values that change on their own; never the open profile
)
Log.i("DuressCheck", scenario.toReportLine(device = "android", runId = runId))
val timing = measureUnlockTiming(
    pins = linkedMapOf("real" to REAL, "duress" to DURESS, "panic" to PANIC, "wrong" to "999999"),
    reset = { restoreTestVault(); showLockScreen() },
    prepare = { pin -> enterPin(pin) },                  // types the PIN, does not confirm; not measured
    unlock = { confirmAndWaitForResult() },              // the clock runs only here
    shown = { openWalletNameOrNull() },                  // null on the lock screen; not measured
    expected = mapOf("real" to REAL_WALLET, "duress" to DECOY_WALLET, "panic" to DECOY_WALLET, "wrong" to null),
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

Type the PIN in `prepare`. Typing takes a little longer or shorter every time, and that noise inside the measured part
can hide a real difference between the PINs.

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
  by the vault, which means that widgets and alerts show nothing while the app is locked, or keeping
  only harmless data there. Decide this with the product owner before offering panic PINs. How the owner sets the wallet
  up again after a panic: [INTEGRATION.md §6](INTEGRATION.md#after-a-panic).
- **Background features that keep the real wallet's data outside the vault** (widget, alerts, scheduled reminders).
  Gallium turned them off inside decoys. With that choice the app does not hide a decoy: the open decoy has no widget or
  alerts, and data of a wallet that is not the open one lies next to the vault. Step 5 describes the alternative.
- **The number of 32-hex files** shows how many profiles have files of their own (step 5).
- **A decoy cannot change its own PIN** (step 4). This is a limit of format v1, not a missing call: the decoy's key is
  also held by the real profile's directory and by panic PINs, which a decoy session cannot update (SPEC §10.5).
  The [v2 preview](API.md#experimental-v2) adds `Session.changePin` after migration. Releases through alpha.11 have no such call.
