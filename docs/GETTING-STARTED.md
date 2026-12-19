# Getting started — for wallet teams

> **For:** wallet developers. **You get:** a working integration on Android (Kotlin), iOS (Swift) or Flutter
> (Dart), from install to the checks before you ship.

This guide targets **alpha.10 and format v1**. The [experimental migration](API.md#experimental-v2) requires a source build.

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
accidentally behave differently. Every outcome — real, duress, panic, wrong — takes the same time, and the real, duress and
panic PINs cause the same file writes. The wallet's job is to show whatever profile it got, keep all per-profile state inside it, and leave no
other traces (see INTEGRATION.md).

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
        OA["openAdmin(realPin)"] --> AD["Admin: addDecoy · addPanic · remove ·<br/>changePrimaryPin · changeProfilePin · setMaxAttempts"]
    end
```

> [!IMPORTANT]
> There is no "which profile is this" call and no flag to store. If you need one, the design has gone wrong.

## 3. Install

Prebuilt packages are attached to each [GitHub release](https://github.com/dsidxavekko/duress-vault/releases)
(currently pre-releases). Check them with `shasum -a 256 -c SHA256SUMS` and
`gh attestation verify <file> --repo dsidxavekko/duress-vault`.

**Android.** Copy `duress-android-<version>.aar` into `app/libs/` and add:

```kotlin
dependencies {
    implementation(files("libs/duress-android-0.1.0-alpha.10.aar"))
    implementation("net.java.dev.jna:jna:5.19.1@aar") // the Kotlin bindings call the native library through JNA
}
```

`minSdk` 24. Native libraries are included for `arm64-v8a`, `armeabi-v7a` and `x86_64`. Release builds that shrink
code with R8 need keep rules for JNA: the AAR carries them from `v0.1.0-alpha.4`; with `alpha.3` or older, copy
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
    path: ../duress-dart-0.1.0-alpha.10
```

The package's build hook (Dart native assets, Dart 3.10+) bundles the right prebuilt library for Android, iOS,
macOS (arm64) and Linux (x86_64). The device secret comes from the platform side; see §4.

**From source** instead: `scripts/build-android.sh`, `scripts/build-ios.sh`, `scripts/gen-bindings.sh` (see the
README).

## 4. Step by step

The snippets use six-digit PINs as `ByteArray`/`Data`/`Uint8List`. Run every vault call **off the main thread**:
each one runs Argon2id (64 MiB) and is padded to at least 750 ms (§6).

### 4.1 Device secret

A 32-byte secret from hardware-backed storage, the same for every profile. Without it, a copied vault file can be
brute-forced offline. Use the recipes in [INTEGRATION.md §1](INTEGRATION.md#1-device-secret-r13): an HMAC key in the
Android Keystore (StrongBox when available), or a Secure Enclave key on iOS. Both are wired into the demo
(`demo/flutter/android/.../MainActivity.kt`, `demo/flutter/ios/Runner/AppDelegate.swift`), which Flutter apps can
copy as is (method channel `duress/device`, method `deviceSecret`).

If the key is lost (app reinstalled, device reset), the vault cannot be opened any more and the user restores from
the seed backup — exactly as after a panic.

### 4.2 Open the vault and create it on first launch

Use one neutral file name in app-private storage, the same in every install (we use `c7`). Create the vault on
first launch even if the user never sets up a decoy: then its presence means nothing. Put it in a directory of its
own and keep that directory out of OS backups (Android: manifest rules; iOS: the flag on the directory, not the
file, because the library replaces the file on every write) — see [INTEGRATION.md §4](INTEGRATION.md#4-os-backups).

```kotlin
// Kotlin
import uniffi.duress_ffi.*

val config = VaultConfig(deviceSecret = DeviceSecret.get(context))          // minUnlockMs = 750 by default
val dir = File(context.filesDir, "s").apply { mkdirs() }                   // excluded in data_extraction_rules.xml
val vault = Vault.withFile(File(dir, "c7").path, config)
if (!vault.isInitialized()) {
    vault.create(CreateConfig(KdfConfig()), realPin, Profile(seedBytes, settingsJson))
}
```

```swift
// Swift
import Duress

let config = VaultConfig(deviceSecret: try DeviceSecret.get())
var dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    .appendingPathComponent("s", isDirectory: true)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
var noBackup = URLResourceValues()
noBackup.isExcludedFromBackup = true
try dir.setResourceValues(noBackup)  // on the directory: the vault file is replaced on every write
let vault = try Vault.withFile(path: dir.appendingPathComponent("c7").path, config: config)
if try !vault.isInitialized() {
    _ = try vault.create(config: CreateConfig(kdf: KdfConfig()), primaryPin: realPin,
                         profile: Profile(secret: seedBytes, settings: settingsJson))
}
```

```dart
// Dart
import 'package:duress/duress.dart';

final secret = await deviceSecret(); // from the platform, see 4.1
// path: <Application Support>/s/c7, its directory excluded from backup (demo/flutter/lib/main.dart: vaultPath)
await Isolate.run(() {
  final vault = Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret));
  if (!vault.isInitialized()) {
    vault.create(config: CreateConfig(kdf: KdfConfig()), primaryPin: realPin,
        profile: Profile(secret: seedBytes, settings: settingsJson));
  }
});
```

`secret` holds whatever the wallet needs to restore itself: BIP-39 entropy or words, a Monero seed, Zcash keys.
`settings` holds everything else that is per profile (accounts, currency, language, network, labels) — usually
JSON. Together they may be up to 3,948 bytes (`maxProfileDataLen()`); larger data goes into SDK files (§4.5).

### 4.3 Unlock

One PIN field and an explicit **OK** button (never check on the N-th digit: that reveals the PIN length).

```kotlin
val session = withContext(Dispatchers.IO) {
    try { vault.unlock(pin) } catch (e: DuressException.InvalidPin) { null }
}
if (session == null) showWrongPin() else showWallet(session.profile())
```

```swift
do {
    let session = try await Task.detached { try vault.unlock(pin: pin) }.value
    showWallet(try session.profile())
} catch DuressError.InvalidPin {
    showWrongPin()
}
```

```dart
// A Vault object cannot cross isolates; create one inside (cheap, and safe: file access is locked).
final profile = await Isolate.run(() {
  try {
    return Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret)).unlock(pin: pin).profile();
  } on InvalidPinDuressException {
    return null;
  }
});
```

Whatever opened — real wallet, decoy, or a decoy after a panic — the app shows it the same way. Keep the
`Session` while the wallet is unlocked and drop it when the app locks.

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

Every profile should have the same set of files of similar size, written in random order (INTEGRATION.md §2). After
a panic the real profile's files are unreadable — their key disappeared with the slot — and can be deleted later
in the background.

### 4.6 Management: decoys and panic PINs

Management needs the real PIN again: `openAdmin(pin)`. With any other PIN it behaves exactly like `unlock` and then
fails with `InvalidPin` — **including a panic PIN, which still wipes**. See §5 for where to put this in the UI.

A decoy should be a complete, believable wallet. The easiest way is a BIP-85 child of the real seed, compatible with
Coldcard: the user can restore it from the same backup, and it needs no separate one.

```kotlin
val admin = vault.openAdmin(realPin)                                         // InvalidPin for any other PIN
val words = 12u
val decoyWords = bip85MnemonicFromSeed(bip39Seed64, words, coldcardDecoyIndex(words, 1u))
val decoyId = admin.addDecoy(decoyPin, Profile(decoyWords.toByteArray(), decoySettingsJson))

// Before this: a mandatory warning that the panic PIN destroys the real wallet on this phone, and confirmation
// that a seed backup exists (INTEGRATION.md §6).
admin.addPanic(panicPin, decoyId, alsoWipe = emptyList())
```

```swift
let admin = try vault.openAdmin(pin: realPin)
let decoyWords = try bip85MnemonicFromSeed(seed: bip39Seed64, words: 12, index: try coldcardDecoyIndex(words: 12, n: 1))
let decoyId = try admin.addDecoy(pin: decoyPin, profile: Profile(secret: Data(decoyWords.utf8), settings: decoySettings))
_ = try admin.addPanic(pin: panicPin, opens: decoyId, alsoWipe: [])
```

```dart
final admin = vault.openAdmin(pin: realPin);
final words = bip85MnemonicFromSeed(seed: bip39Seed64, words: 12, index: coldcardDecoyIndex(words: 12, n: 1));
final decoyId = admin.addDecoy(pin: decoyPin, profile: Profile(secret: Uint8List.fromList(utf8.encode(words)), settings: decoySettings));
admin.addPanic(pin: panicPin, opens: decoyId, alsoWipe: []);
```

Other management calls: `profiles()` (ids, kinds, and which decoy each panic PIN opens), `readDecoy`,
`updateDecoy`, `remove` (a decoy still opened by a panic PIN must lose that panic PIN first), `changePrimaryPin`,
`changeProfilePin`, `setMaxAttempts`. The vault has four slots: the real profile plus up to three decoys and panic
PINs in total.

Make the decoy believable: its own accounts and settings, some history, a balance the user could plausibly own.
An empty wallet invites "where is the rest?".

## 5. Things that are easy to get wrong

**Where decoy management lives.** The session never reveals its kind, so the app cannot hide a "Hidden wallets"
menu in a decoy by itself. If a decoy shows that menu and asks for the PIN, an attacker who was given the duress
PIN will type it, get "wrong PIN" for a PIN that just worked, and become suspicious. Options:

- reach management only from a place a coerced user is never asked to go, for example an "Advanced" entry on the
  lock screen that asks for the PIN before any wallet is open;
- word the prompt so that a failure is unremarkable ("enter the PIN you set up hidden wallets with").

This is an open UX question; we would like to hear what fits your app.

**Biometrics.** A fingerprint unlocks one profile only, and under coercion the attacker presses the finger
themselves. When a decoy is configured, disable biometric unlock or bind it to the decoy, and warn the user.

**Timing outside the library.** The library equalises its own time (§6). Do not undo it: no network request,
animation or database migration that depends on the profile *before* the wallet screen is shown.

**After a panic** show the decoy at once. Any clean-up of the real profile's SDK files happens later, in the
background.

**Existing users.** When an existing wallet adopts the vault, move its current seed and settings into a new vault
as the real profile, then delete the old copies (old Keystore/Keychain entries, preference files). PINs shorter
than six digits should be replaced (SPEC §10.2).

**Errors.** Show one generic message for `InvalidPin`, whatever the reason. Handle the rest as in the table in
[API.md](API.md#errors).

**More than one process.** `Vault.withFile` locks the file (`c7.lock`) for every operation, so background
services, other processes and Flutter isolates may open the same vault. A `VaultStorage` you implement yourself
gets no such lock.

**Storage you implement yourself.** Run `checkStorage` on it once, in an instrumented test, on a new and empty
location of the same kind ([API.md](API.md#checking-an-implementation)): it shows a storage that is not binary-safe,
keeps data only in the instance, or writes in place, before a user's vault depends on it.

## 6. Timing and parameters

- `minUnlockMs` (default 750 ms): every `unlock` and `openAdmin` takes at least this long, whatever the outcome.
  The statistical test `crates/duress-core/tests/timing.rs` checks it: with padding, real, duress, panic and wrong
  PINs are indistinguishable. Every attempt writes the file exactly twice, whatever the outcome, but the work
  after the KDF still differs a little, so do not turn the padding off. Keep `minUnlockMs` above the slowest
  unlock on your users' phones, including two file writes.
- Argon2id defaults: 64 MiB, 3 passes, 1 lane. Measured full unlocks (without padding): Pixel 10 Pro 161 ms,
  Nothing Phone 2a Plus 161 ms, Redmi Note 11 369 ms, Redmi Note 12 368 ms. Keep the defaults unless you measured
  your own devices.
- `maxAttempts` (default 0 = off): auto-wipe after that many consecutive wrong PINs. Offer it only after the user
  confirmed a seed backup.

## 7. Before you ship

- [ ] Device secret from hardware-backed storage, neutral key alias (INTEGRATION.md §1).
- [ ] Vault created on first launch for every user; neutral file name; excluded from OS backups (§4).
- [ ] No profile-dependent state outside the vault and its blob files; small per-profile state in `settings`;
      nothing written on unlock alone (§2).
- [ ] Same UI, same screens, same timing for every profile; manual PIN confirmation; keyboard learning off (§3).
- [ ] Panic and auto-wipe only after a backup warning (§6).
- [ ] Network sync only for the open profile (§5).
- [ ] Help text of the duress mode says: turn the phone off before a checkpoint or a border (§7).
- [ ] Byte arrays with seeds and PINs wiped after use; PINs and seeds never kept as strings (§2).
- [ ] Tested on real phones with all four outcomes, including "after a panic, the real PIN is rejected".
- [ ] The integration checker passes: static scan, PIN scenario and timing check, joined with `--all`
      ([tools/duress-check](../tools/duress-check/README.md#one-report-for-all-three-parts)).

Questions, or something that does not fit your wallet: open an issue. Security problems: [SECURITY.md](../SECURITY.md).
