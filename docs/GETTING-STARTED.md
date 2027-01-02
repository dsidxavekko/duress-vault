# Getting started — for wallet teams

[← All documentation](README.md)

> **For:** wallet developers. **You get:** a working integration on Android (Kotlin), iOS (Swift) or Flutter
> (Dart), from install to the checks before you ship.

This guide targets **alpha.11 and format v1**. The [experimental migration](API.md#experimental-v2) requires a source build.

**Contents:** [The idea](#1-the-idea-in-five-sentences) · [What you call](#2-what-you-call-and-when) ·
[Install](#3-install) · [Step by step](#4-step-by-step) · [Easy to get wrong](#5-things-that-are-easy-to-get-wrong) ·
[Timing](#6-timing-and-parameters) · [Before you ship](#7-before-you-ship)

It is the practical companion to:

- [INTEGRATION.md](INTEGRATION.md) — the checklist of everything *outside* the library the app must get right
  (device secret, file names, UI, backups, network). Read it before shipping; most leaks we found in existing
  wallets were there, not in the cryptography.
- [API.md](API.md) — every type, method and error, in all languages.
- [Validation](VALIDATION.md#check-the-app) — check development tools, collect app reports and distinguish a failed test from a missing result.
- [SPEC.md](SPEC.md) — the file format and the unlock algorithm.

> [!WARNING]
> v0.1, not audited. Fine for prototypes, reviews and test builds. Do not protect real funds with it until an
> external audit is done.

## 1. The idea in five sentences

The wallet keeps everything that differs between profiles — the seed and the settings — inside one vault file of a
fixed size (16,637 bytes). The user has one real PIN and may add up to three more: duress PINs that open complete
decoy wallets, and panic PINs that open a decoy *and* silently destroy the real profile. `unlock(pin)` returns a
session for whichever profile the PIN opens and **never tells the app which kind it is**, so the app cannot
accidentally behave differently. Every outcome — real, duress, panic, wrong — takes at least the same minimum time, which
hides the difference while it is longer than the slowest unlock on the phone (§6). The real, duress and panic PINs cause the same file writes. The wallet's job is to show whatever profile it got, keep all per-profile state inside it, and leave no
other traces (see INTEGRATION.md). Funds that the seed backup restores survive a panic; anything else in the real
profile is gone (INTEGRATION.md §6).

## 2. What you call, and when

```mermaid
flowchart LR
    subgraph first["First launch"]
        DS["deviceSecret()"] --> WF["Vault.withFile(path, config)"] --> CR["create(realPin, realProfile)<br/><i>always, even without decoys</i>"]
    end
    subgraph lock["Lock screen"]
        UN["unlock(pin)"] -->|ok| SE[Session]
        UN -->|InvalidPin| WR["Wrong PIN<br/><i>always the same message</i>"]
        SE --> PR["profile() → show the wallet"]
        SE --> ST["setSettings(…) → persist settings"]
        SE --> BL["blobName / blobKey → SDK databases"]
    end
    subgraph mgmt["Management"]
        OA["openAdmin(realPin)"] --> AD["Admin: addDecoy · addPanic · remove ·<br/>changePrimaryPin · changeProfilePin · setMaxAttempts"] --> AW["wipe()"]
    end
```

> [!IMPORTANT]
> There is no "which profile is this" call, and no flag about it may exist outside the vault. If your app has to know
> (for example to find its existing seed file), keep a marker inside that profile's encrypted `settings`
> ([ANDROID.md §3](ANDROID.md#3-decide-what-goes-into-each-slot)), and never let the user see a difference.

## 3. Install

Prebuilt packages are attached to each [GitHub release](https://github.com/dsidxavekko/duress-vault/releases)
(currently pre-releases). Check the checksums and the build provenance. Name the tag you meant to download: without
`--source-ref` the command also accepts the files of an older release.

```bash
TAG=v0.1.0-alpha.11
shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify "duress-android-${TAG#v}.aar" --repo dsidxavekko/duress-vault --source-ref "refs/tags/$TAG" \
  --signer-workflow dsidxavekko/duress-vault/.github/workflows/release.yml
```

**Android.** Copy `duress-android-<version>.aar` into `app/libs/` and add:

```kotlin
dependencies {
    implementation(files("libs/duress-android-0.1.0-alpha.11.aar"))
    implementation("net.java.dev.jna:jna:5.19.1@aar") // the Kotlin bindings call the native library through JNA
}
```

`minSdk` 24. Native libraries are included for `arm64-v8a`, `armeabi-v7a` and `x86_64`. Release builds that shrink
code with R8 need keep rules for JNA: the AAR carries all of them from `v0.1.0-alpha.11`; with an older one, copy
them from [ANDROID.md §1](ANDROID.md#1-add-the-library) into your `proguard-rules.pro`. An existing
native wallet: follow [ANDROID.md](ANDROID.md) step by step.

**iOS.** Unzip `duress-ios-<version>.zip` and add the folder as a local Swift package (Xcode → Add Package
Dependencies → Add Local…), then `import Duress`. iOS 15+, device (arm64) and simulator (arm64 and x86_64, i.e. Apple Silicon and Intel Macs).

The [Swift example](IOS.md) in the source checkout demonstrates switching profiles and locking
a file-backed session. It needs alpha.9 or newer. Run it from the source checkout.

**Flutter.** Unzip `duress-dart-<version>.zip` next to your app and add a path dependency:

```yaml
dependencies:
  duress:
    path: ../duress-dart-0.1.0-alpha.11
```

The package's build hook (Dart native assets, Dart 3.10+) bundles the right prebuilt library for Android, iOS,
macOS (arm64) and Linux (x86_64). The device secret comes from the platform side; see §4.

**From source** instead: `scripts/build-android.sh` (needs Rust 1.98 or newer), `scripts/build-ios.sh`, `scripts/gen-bindings.sh` (see the
README).

## 4. Step by step

The snippets use six-digit PINs as `ByteArray`/`Data`/`Uint8List`. Run every vault call **off the main thread**:
`create`, `unlock`, `openAdmin` and every PIN change run Argon2id (64 MiB), `unlock` and `openAdmin` take at least
750 ms (§6), and all the others can wait for the file. Wipe every `Session` and `Admin` and release the `Vault` when
you are done: dropping the reference is not a wipe ([INTEGRATION.md §2](INTEGRATION.md#2-what-to-store-and-where)).

### 4.1 Device secret

A 32-byte secret from hardware-backed storage, the same for every profile. Without it, a copied vault file can be
brute-forced offline. Use the recipes in [INTEGRATION.md §1](INTEGRATION.md#1-device-secret-r13): an HMAC key in the
Android Keystore (StrongBox when available), or a Secure Enclave key on iOS. Both are wired into the demo
(`demo/flutter/android/.../MainActivity.kt`, `demo/flutter/ios/Runner/AppDelegate.swift`), which Flutter apps can
copy (method channel `duress/device`, method `deviceSecret`; its argument is the path of the vault file as a string,
because both platforms generate a key only while that file does not exist, and iOS recognises a vault of the earlier
recipe by it. The error code `device_secret_missing` means that the vault is there but its key is gone, `device_secret_outdated`
(iOS) that only the key of the earlier recipe is there; every other error may pass. `deleteDeviceSecret` deletes the key: call it only
in a reset, after the vault file is gone). Never create a key while a vault file exists, and do not
treat a passing Keystore error as a lost key: both rules are in INTEGRATION.md §1.
An iOS app that copied the recipe from 0.1.0-alpha.10 or earlier has to replace it; the steps are in the same section.

If the key is lost while the file stays (for example the file was copied from another phone), the vault cannot be
opened any more and the user restores from the seed backup. Reinstalling the app removes the file, so the app starts
with its first launch. (The iOS Keychain item can survive that; the recipe then uses it again.)

### 4.2 Open the vault and create it on first launch

Use one neutral file name in app-private storage, the same in every install (we use `c7`). Create the vault on
first launch even if the user never sets up a decoy: then its presence means nothing. Put it in a directory of its
own and keep that directory out of OS backups (Android: manifest rules; iOS: the flag on the directory, not the
file, because the library replaces the file on every write) — see [INTEGRATION.md §4](INTEGRATION.md#4-os-backups).

```kotlin
// Kotlin
import uniffi.duress_ffi.*

val dir = File(context.noBackupFilesDir, "s").apply { mkdirs() }           // never in a backup or a device transfer
val file = File(dir, "c7")
withContext(Dispatchers.IO) {
    val secret = DeviceSecret.get(file)                                    // new key only while there is no file
    val vault = Vault.withFile(file.path, VaultConfig(deviceSecret = secret))   // minUnlockMs = 750 by default
    try {
        if (!vault.isInitialized()) {
            vault.create(CreateConfig(KdfConfig()), realPin, Profile(seedBytes, settingsJson)).wipe()
        }
    } finally {
        vault.close()
        secret.fill(0)
    }
}
```

```swift
// Swift, in an actor or a background task
import Duress

var dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    .appendingPathComponent("s", isDirectory: true)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
var noBackup = URLResourceValues()
noBackup.isExcludedFromBackup = true
try dir.setResourceValues(noBackup)  // on the directory: the vault file is replaced on every write
let path = dir.appendingPathComponent("c7").path
let config = VaultConfig(deviceSecret: try DeviceSecret.get(vaultFile: path))
let vault = try Vault.withFile(path: path, config: config)
defer { vault.wipe() }
if try !vault.isInitialized() {
    let admin = try vault.create(config: CreateConfig(kdf: KdfConfig()), primaryPin: realPin,
                                 profile: Profile(secret: seedBytes, settings: settingsJson))
    admin.wipe()
}
```

```dart
// Dart
import 'package:duress/duress.dart';

final secret = await deviceSecret(path); // from the platform, see 4.1
// path: <Application Support>/s/c7, its directory excluded from backup (demo/flutter/lib/main.dart: vaultPath)
await Isolate.run(() {
  final vault = Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret));
  try {
    if (!vault.isInitialized()) {
      vault.create(config: CreateConfig(kdf: KdfConfig()), primaryPin: realPin,
          profile: Profile(secret: seedBytes, settings: settingsJson)).wipe();
    }
  } finally {
    vault.dispose();
  }
});
```

The Swift and Dart snippets leave copies of the device secret and the seed in memory. Wipe the ones you own when the
wallet locks: `fillRange` on a Dart `Uint8List` (`Isolate.run` copies what it captures, so wipe on both sides), `resetBytes`
on a Swift `Data` that nothing else holds. `Data` is copy-on-write: while `config` still has the secret, `resetBytes`
clears a new copy and leaves the old bytes.

`secret` holds whatever the wallet needs to restore itself: BIP-39 entropy or words, a Monero seed, Zcash keys.
`settings` holds everything else that is per profile (accounts, currency, language, network, labels) — usually
JSON. Together they may be up to 3,948 bytes (`maxProfileDataLen()`); larger data goes into SDK files (§4.5).

### 4.3 Unlock

One PIN field and an explicit **OK** button (never check on the N-th digit: that reveals the PIN length).

```kotlin
var session: Session? = null
try {
    withContext(Dispatchers.IO) {
        session = try { vault.unlock(pin) } catch (e: DuressException.InvalidPin) { null }
    }
} catch (e: Exception) {
    session?.wipe()   // cancelled during the unlock (the screen is gone): `withContext` drops its result
    vault.close()
    throw e
}
if (session == null) showWrongPin() else showWallet(session.profile())

// When the wallet locks or goes to the background:
session?.wipe()
vault.close()
```

```swift
defer { vault.wipe() }  // on every path, also after an error; an open session keeps working without it
let session: Session?
do {
    session = try await Task.detached { try vault.unlock(pin: pin) }.value
} catch DuressError.InvalidPin {
    session = nil
}
if let session { showWallet(try session.profile()) } else { showWrongPin() }

// Keep `session` while the wallet is open. When it locks or goes to the background:
session?.wipe()
```

```dart
// Vault, Session and Admin must not cross isolates; create them inside (cheap, and safe: file access is locked).
final profile = await Isolate.run(() {
  final vault = Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret));
  try {
    final session = vault.unlock(pin: pin);
    try {
      return session.profile();
    } finally {
      session.wipe();
    }
  } on InvalidPinDuressException {
    return null;
  } finally {
    vault.dispose();
  }
});
```

Whatever opened — real wallet, decoy, or a decoy after a panic — the app shows it the same way. Keep the `Session`
while the wallet is unlocked, in every profile alike, and call `wipe()` when the app locks. In Dart, keep it in one
long-lived isolate that does all vault work and exchanges plain data with the UI, or unlock again when you need it.

**Lock when the app leaves the foreground** and after a few minutes without a touch, by the same rule in every profile
([INTEGRATION.md §3](INTEGRATION.md#3-ui-behaviour-r14)).

**A PIN prompt inside the open wallet** (confirm a payment, show the seed) runs the same `unlock`, so a panic PIN typed
there wipes the real wallet. If the PIN opens any profile other than the open one, wipe both sessions and go to the
lock screen, whichever PIN it was. Do not answer "wrong PIN" and stay: the rule is in INTEGRATION.md §3.

### 4.4 Save settings

```kotlin
session.setSettings(newSettingsJson)          // or session.save(Profile(secret, settings))
```

If two parts of the app can hold a session of the same profile (a screen and a background sync, two isolates),
`save` lets the later write replace the earlier one. Use `saveIfUnchanged(profile)` instead: it returns `false` and
writes nothing when another session saved the profile first, and `profile()` then returns what is stored, ready to
merge and save again.

The write goes only into the open profile's slot. Never write profile-dependent state anywhere else
(SharedPreferences, UserDefaults, file names): no `isDuressEnabled`, no "last opened profile", no PIN count.
Small per-profile state — reminders, tutorial progress, which features were used — belongs in `settings` too, not in
a preference file per profile: a decoy's own file appears the first time it is used (INTEGRATION.md §2). And do not
write anything merely because a profile was opened.

### 4.5 SDK databases and other files

Wallet SDKs keep their own files (BDK SQLite, Zcash block cache, Monero wallet files). Give each a name and a key
that depend on the open profile:

```kotlin
val name = session.blobName("bdk.sqlite")   // 32 hex characters, unique per profile, says nothing
val key = session.blobKey()                 // 32 bytes; encrypt the file's contents with it
```

`blobKey()` is one key for all files of the profile, so derive a key for each file from it: HMAC-SHA256 with the blob key
as the key and the logical name as the message. Then:

- **A file you replace as a whole:** AES-256-GCM or XChaCha20-Poly1305 with a new random nonce for every write, stored
  in front of the ciphertext, and the logical name as associated data. If authentication fails, treat the file as damaged.
- **A database that changes in place:** the database's own encryption, such as SQLCipher with the derived key as a raw key.

Neither notices an older copy of the file that somebody puts back.

Every profile should have the same set of files of similar size, written in random order (INTEGRATION.md §2). After
a panic the real profile's files are unreadable, because their key disappeared with the slot. Leave them: the app cannot
tell a decoy session from one after a panic, so a file it cannot name may belong to a real wallet that still exists.
The number of such files shows how many profiles there are; a decoy that keeps everything in `settings` needs none.

### 4.6 Management: decoys and panic PINs

Management needs the real PIN again: `openAdmin(pin)`. With any other PIN it behaves exactly like `unlock` and then
fails with `InvalidPin` — **including a panic PIN, which still wipes**. Lock the open wallet before asking for this PIN.
See §5 for where to put this in the UI: the obvious places reveal a decoy.

A decoy should be a complete, believable wallet. The easiest way is a BIP-85 child of the real seed, compatible with
Coldcard: the user can restore it from the same backup, and it needs no separate one.

```kotlin
// A panic PIN a typing error away from the real or a decoy PIN destroys the wallet by accident, and the vault itself
// refuses only equal PINs. Show what is wrong and ask for another PIN. Include the PINs of decoys added earlier: the
// user has to type them again (INTEGRATION.md §3).
if (checkPins(listOf(realPin, decoyPin), listOf(panicPin)).any { it.blocking }) return

val admin = vault.openAdmin(realPin)                                         // InvalidPin for any other PIN
try {
    val words = 12u
    val decoyWords = bip85MnemonicBytesFromSeed(bip39Seed64, words, coldcardDecoyIndex(words, 1u))
    val decoyId = admin.addDecoy(decoyPin, Profile(decoyWords, decoySettingsJson))
    decoyWords.fill(0)

    // Before this: a mandatory warning that the panic PIN destroys the real wallet on this phone, and a check of some
    // words of the recovery phrase and of the backup of everything else in the wallet (INTEGRATION.md §6).
    admin.addPanic(panicPin, decoyId, alsoWipe = emptyList())
} finally {
    admin.wipe()
}
```

```swift
// Show what is wrong and ask for another PIN (see the Kotlin example).
if checkPins(walletPins: [realPin, decoyPin], panicPins: [panicPin]).contains(where: { $0.blocking }) { return }

let admin = try vault.openAdmin(pin: realPin)
defer { admin.wipe() }
var decoyWords = try bip85MnemonicBytesFromSeed(seed: bip39Seed64, words: 12, index: try coldcardDecoyIndex(words: 12, n: 1))
defer { decoyWords.resetBytes(in: 0..<decoyWords.count) }
let decoyId = try admin.addDecoy(pin: decoyPin, profile: Profile(secret: decoyWords, settings: decoySettings))
// Only after the warning and the check of the recovery phrase (see the Kotlin example).
_ = try admin.addPanic(pin: panicPin, opens: decoyId, alsoWipe: [])
```

```dart
// Show what is wrong and ask for another PIN (see the Kotlin example).
if (checkPins(walletPins: [realPin, decoyPin], panicPins: [panicPin]).any((p) => p.blocking)) return;

final admin = vault.openAdmin(pin: realPin);
try {
  final words = bip85MnemonicBytesFromSeed(seed: bip39Seed64, words: 12, index: coldcardDecoyIndex(words: 12, n: 1));
  final decoyId = admin.addDecoy(pin: decoyPin, profile: Profile(secret: words, settings: decoySettings));
  words.fillRange(0, words.length, 0);
  // Only after the warning and the check of the recovery phrase (see the Kotlin example).
  admin.addPanic(pin: panicPin, opens: decoyId, alsoWipe: []);
} finally {
  admin.wipe();
}
```

The screen that turns the panic PIN on also needs a [warning about the legal
risk](INTEGRATION.md#6-seed-backup-and-the-risk-of-loss-g4): in some countries, erasing data during a search may be
a crime. The library cannot show it for you.

Other management calls: `profiles()` (ids, kinds, and which decoy each panic PIN opens), `readDecoy`,
`updateDecoy`, `remove` (a decoy still opened by a panic PIN must lose that panic PIN first), `changePrimaryPin`,
`changeProfilePin`, `setMaxAttempts`. The vault has four slots: the real profile plus up to three decoys and panic
PINs in total.

Make the decoy believable: its own accounts and settings, some history, a balance the user could plausibly own.
An empty wallet invites "where is the rest?". So does one that has not been opened or synced since the day it was made:
advise the owner to use it from time to time, and never to fund it from the real wallet, which links the two on the
blockchain (INTEGRATION.md §3).

After a panic the vault has no real profile any more: `create` and `openAdmin` fail for good. How the owner sets the
wallet up again, and why that action must exist in every profile, is in
[INTEGRATION.md §6](INTEGRATION.md#after-a-panic).

## 5. Things that are easy to get wrong

**Where decoy management lives.** `openAdmin` accepts only the real PIN. In a wallet without a decoy that is the only
PIN there is, so any screen behind `openAdmin` opens with it. An attacker who was given a duress or panic PIN types it
on the same screen and is refused. That proves a hidden profile, wherever the screen is and however the refusal is
worded. In format v1 this covers hidden wallets, auto-wipe **and "Change PIN"**. The library cannot remove the
difference, so the choice is yours:

| Option | What an attacker with a decoy PIN sees | What it costs |
| --- | --- | --- |
| **No management screen.** Decoys and panic PINs are set up only while the wallet is created or restored (`create` returns the `Admin`) | No screen to try, in any install | Every later change, a new PIN included, needs a reset and a restore from the backup |
| **A management code** (below) | "Not available: wrong PIN or code", as in a wallet whose owner skipped the code | Whoever skipped the code needs a reset and a restore to add a decoy or, in v1, to change the PIN. "I skipped it" is believable only if most users do skip it |
| **PIN only** | A refusal that a wallet without a decoy never gives | The app does not hide that a decoy exists. Do not promise users that it does |

How a management code works:

- One entry leads to everything that needs `openAdmin`. It exists in every install and every profile and asks for the
  PIN and the code.
- The code can be chosen **only while the wallet is created or restored**. The app offers it to everyone and skips it by
  default. It never shows whether a code exists and never lets anyone add one later: that would work only for the
  real PIN and would be the same giveaway again.
- A salted hash of the code is kept in the real profile's `settings`, nowhere else.
- The app locks the open wallet, calls `openAdmin(pin)` and then compares the code. A wrong PIN, a wrong code and a
  missing code all give the one text above, and the app returns to the lock screen. `wipe()` the `Admin` when the code
  does not match. A panic PIN entered here wipes, as everywhere.
- Refused tries with a decoy PIN do not count toward auto-wipe; wrong PINs do.

We tested this recipe against the library, not in an app with real screens. Tell us what fits your app.

**Biometrics.** A fingerprint unlocks one profile only, and under coercion the attacker presses the finger
themselves. Do not hide or refuse the switch when a decoy exists: that shows the decoy. Offer the same switch in every
profile, bound to the profile that is open when it is switched on, and move it to the decoy when the owner creates
one ([INTEGRATION.md §3](INTEGRATION.md#3-ui-behaviour-r14)). The same goes for widgets and alerts: they exist in every
profile and show nothing about any profile while the app is locked.

**Timing outside the library.** The library equalises its own time (§6). Do not undo it: no network request,
animation or database migration that depends on the profile *before* the wallet screen is shown.

**After a panic PIN** show the decoy at once and clean nothing up (§4.5).

**Panic PINs and typing errors.** One mistyped digit of the real PIN must not give the panic PIN. Refuse a panic PIN
that is too close to the real or a decoy PIN: [`checkPins`](API.md#checking-new-pins) finds it (INTEGRATION.md §3).

**Existing users.** When an existing wallet adopts the vault, move its current seed and settings into a new vault
as the real profile. Before deleting the old copies (old Keystore/Keychain entries, preference files), prove that the
new vault opens: fetch the device secret again, open the file through a new `Vault` with the new PIN and compare the
secret. Better, keep the old copy until the first successful unlock after a restart of the app. **Until the old copy is
deleted, do not offer decoys, panic PINs, auto-wipe or a PIN change:** a panic erases only the vault, and the old copy would
still open the real wallet ([ANDROID.md §9](ANDROID.md#9-existing-users)). PINs shorter than six digits should be replaced
(SPEC §10.2).

**Errors.** Show one generic message for `InvalidPin`, whatever the reason. Handle the rest as in the table in
[API.md](API.md#errors). On a full phone every PIN, a panic PIN included, fails with `Io` and wipes nothing: show one
fixed text for it (INTEGRATION.md §3).

**More than one process.** `Vault.withFile` locks the file (`c7.lock`) for every operation, so background
services, other processes and Flutter isolates may open the same vault. Never delete `c7.lock`, not even in a reset. A
`VaultStorage` you implement yourself gets no lock across processes from `Vault.withStorage`; use
`Vault.withStorageAndLockFile` if more than one process can reach it.

**Storage you implement yourself.** Run `checkStorage` on it once, in an instrumented test, on a new and empty
location of the same kind ([API.md](API.md#checking-an-implementation)): it shows a storage that is not binary-safe,
keeps data only in the instance, writes in place or does not delete, before a user's vault depends on it. It cannot see
whether `store` returns before the bytes are on disk; that is yours to ensure. Erase such a vault with `Vault.delete()`
only, never by removing the bytes yourself: an unlock that is still running would write them back.

## 6. Timing and parameters

- `minUnlockMs` (default 750 ms): every `unlock` and `openAdmin` takes at least this long, whatever the outcome.
  The statistical test `crates/duress-core/tests/timing.rs` checks it: with padding, real, duress, panic and wrong
  PINs are indistinguishable. Every attempt writes the file exactly twice, whatever the outcome, but the work
  after the KDF still differs a little, so do not turn the padding off. Keep `minUnlockMs` above the slowest
  unlock on your users' phones, including two file writes.
- Argon2id defaults: 64 MiB, 3 passes, 1 lane. Measured full unlocks (without padding): Pixel 10 Pro 161 ms,
  Nothing Phone 2a Plus 161 ms, Redmi Note 11 369 ms, Redmi Note 12 368 ms. Keep the defaults unless you measured
  your own devices.
- `maxAttempts` (default 0 = off): auto-wipe after that many wrong PINs since the last unlock with the **real** PIN.
  Opening a decoy does not reset the count, so typing errors add up while the owner uses a decoy, and an attacker can
  detect a decoy with it. We recommend not offering it together with decoys (INTEGRATION.md §6). Offer it only after
  the user has entered some words of the recovery phrase and confirmed a backup of everything else in the wallet.

## 7. Before you ship

- [ ] Device secret from hardware-backed storage, neutral key alias; no new key while a vault file exists
      (INTEGRATION.md §1).
- [ ] Vault created on first launch for every user; neutral file name; excluded from OS backups (§4).
- [ ] No profile-dependent state outside the vault and its blob files; small per-profile state in `settings`;
      nothing written on unlock alone (§2).
- [ ] Same UI, same screens, same timing for every profile; manual PIN confirmation; keyboard learning off (§3).
- [ ] Settings, biometrics and background features compared with an install that has no decoy: no difference (§3).
- [ ] A management screen follows one of the options in §5 above, and the app promises no more than that option gives.
- [ ] The app locks in the background and after an idle time; a panic PIN at an in-app prompt ends on the lock screen
      (§3).
- [ ] Panic and auto-wipe only after a backup warning that names what the seed does not restore; a panic PIN close to
      another PIN is refused; "Erase this wallet and set up again" works the same in every profile (§3, §6).
- [ ] A panic PIN or auto-wipe cannot be turned on until the user has entered some words of the real wallet's recovery
      phrase correctly; a checkbox is not enough (§6).
- [ ] The panic PIN is optional, and the screen that turns it on warns about the legal risk (§6).
- [ ] Network sync only for the open profile (§5).
- [ ] Help text of the duress mode says: turn the phone off before a checkpoint or a border (§7).
- [ ] Byte arrays with seeds and PINs wiped after use; PINs and seeds never kept as strings; every `Session` and `Admin`
      wiped and every `Vault` released (§2).
- [ ] Tested on real phones with all four outcomes, including "after a panic, the real PIN is rejected".
- [ ] The integration checker passes: static scan, PIN scenario and timing check, joined with `--all`
      ([tools/duress-check](../tools/duress-check/README.md#one-report-for-all-three-parts)).

Questions, or something that does not fit your wallet: open an issue. Security problems: [SECURITY.md](../SECURITY.md).
