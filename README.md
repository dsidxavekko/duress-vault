<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <img src="docs/assets/hero-light.png" alt="duress-vault: decoy and panic PINs for any crypto wallet">
</picture>

<br>

[![CI](https://github.com/dsidxavekko/duress-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dsidxavekko/duress-vault?include_prereleases&label=release)](https://github.com/dsidxavekko/duress-vault/releases)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17664/badge)](https://www.bestpractices.dev/projects/17664)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dsidxavekko/duress-vault/badge)](https://scorecard.dev/viewer/?uri=github.com/dsidxavekko/duress-vault)
[![Rust coverage: at least 95 %](https://img.shields.io/badge/Rust%20coverage-%E2%89%A5%2095%25-brightgreen)](docs/DEVELOPMENT.md#tests)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Rust core · Kotlin · Swift · Dart / Flutter · Python

**[Getting started](docs/GETTING-STARTED.md)** ·
**[Documentation](docs/README.md)** ·
**[Specification](docs/SPEC.md)** ·
**[Roadmap](docs/ROADMAP.md)** ·
**[Security](SECURITY.md)**

</div>

> [!WARNING]
> **Not audited yet. Do not protect real funds with it.** The library and its specification (v0.1, draft) are ready
> for prototypes, reviews and test builds. An external audit is planned, subject to funding.

## Why

Someone stops you at a border, at a checkpoint or on the street and says: *"Unlock your wallet. Show me."*
Refusing can be dangerous.

With duress-vault, a wallet app gives you more than one PIN:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pins-dark.png">
  <img src="docs/assets/pins-light.png" alt="Five screens of the demo. One lock screen; the real PIN opens the real wallet with 2.5 BTC; the duress PIN opens a decoy with 0.004 BTC; the panic PIN opens the same decoy and wipes the real wallet; after that the real PIN is a wrong PIN.">
</picture>

<sub>The [Flutter demo](demo/flutter/README.md) on the iOS simulator.</sub>

| PIN | What opens | What else happens |
| --- | --- | --- |
| **Real PIN** | Your real wallet | Nothing |
| **Duress PIN** | A decoy: a complete, normal-looking wallet with its own balance, history and settings | Nothing |
| **Panic PIN** | The same decoy | The real wallet is silently removed from the vault file on this phone |

> [!IMPORTANT]
> A panic is not a [forensic erase](docs/SPEC.md#9-limitations-honestly). Funds that your seed backup restores are safe, and
> [you restore them later](docs/INTEGRATION.md#after-a-panic). Anything else in the wallet is gone.

Several wallets already have something like this, but each team built its own, and a review of open-source
implementations found ways to tell the decoy apart in most of them. duress-vault is one shared, open, carefully
tested implementation that any wallet (Bitcoin, Monero, Zcash or any other) can plug in.

## How it works

The [alpha.11 packages](https://github.com/dsidxavekko/duress-vault/releases/tag/v0.1.0-alpha.11)
and quick start use **format v1**. This branch also includes an [experimental v2 API](docs/API.md#experimental-v2)
for changing a profile’s own PIN. Migration is explicit and one-way. No released package, alpha.11 included, can open a migrated file.

```mermaid
flowchart LR
    PIN([PIN entered]) --> KDF["One Argon2id<br/>+ hardware device secret"]
    KDF --> TRY["Try all 4 slots<br/>(same work every time)"]
    TRY -->|real| R[Real wallet]
    TRY -->|duress| D[Decoy wallet]
    TRY -->|panic| P["Wipe the real slot<br/>in the same write"] --> D
    TRY -->|no match| W[Wrong PIN]
    R & D & W --> PAD["Padded to at least 750 ms"]
```

- **The file does not show how many wallets it holds.** It always has 16,637 bytes and four encrypted slots. Empty slots
  are random bytes, and every write re-encrypts the whole file. With a
  [device secret](docs/INTEGRATION.md#1-device-secret-r13), one wallet looks the same as four.
- **Every PIN takes the same path.** One Argon2id (64 MiB), then all four slots are tried whatever the outcome. A panic
  decrypts one slot more; the minimum time hides that while it is above the slowest unlock.
- **A copied file cannot be brute-forced elsewhere.** The device secret comes from the phone's secure hardware (Android Keystore /
  StrongBox, iOS Secure Enclave), so guessing PINs on another
  machine does not work, and the wrong-PIN counter cannot be edited without it.
- **The app is never told which profile opened.** `unlock(pin)` returns a session, not a "this is the decoy" flag, so
  the app cannot accidentally behave differently.
- **A panic wipes in one atomic write**, the same one that opens the decoy.

<details>
<summary><b>The finer points:</b> interrupted wipes, decoy seeds, memory</summary>

- **When a panic does not wipe.** The write does not happen if the app is killed during the attempt's key derivation
  (well under a second), or if the storage refuses to write, for example on a full phone. Then no wallet is shown
  either: every PIN gives the same error and nothing is wiped ([SPEC §7](docs/SPEC.md#7-panic-r9)).
- **Decoys from your main seed** use BIP-85 at Coldcard's indexes, so a decoy restores from the same backup. Whoever
  later gets the main seed can prove the decoy came from it; use an independent seed where that matters.
- **Secrets are wiped from memory** on the Rust side: derived keys and profiles on drop, and, in the mobile, Dart and
  Python bindings, every Rust heap block (including UniFFI's copies) before it is freed. Byte arrays handed to the app
  are its own to wipe, strings cannot be wiped at all, and stack temporaries are not reached
  ([INTEGRATION.md §2](docs/INTEGRATION.md#2-what-to-store-and-where)).

</details>

The [architecture](docs/ARCHITECTURE.md) shows the parts, and the [specification](docs/SPEC.md) records every decision.

## What it protects against, and what it does not

| ✅ Protects against | ❌ Does not protect against |
| --- | --- |
| Someone who forces you to unlock the phone and the wallet | A forensic lab with long access to a seized phone |
| Someone who copies the app's files and inspects them (with the device secret) | Spyware or malware already running on the phone |
| Someone who measures how long an unlock takes | An attacker who already knows your real balance or xpub |
| Brute force of a copied vault file (with the device secret) | Losing the phone *and* the seed backup |
| Someone who looks for a flag, a file name or a file size that gives a decoy away (if the app follows the guides) | Someone who tries a [management screen](docs/GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong) that refuses a decoy's PIN |
| | Someone who saved the vault file before a panic, puts it back on the same phone and learns the real PIN: the old file still holds the real wallet ([SPEC §9](docs/SPEC.md#9-limitations-honestly)) |
| | Seeing that the app *supports* decoys: the library's name is in the installed app |

**The app around the vault can still give a decoy away.** The library keeps no setting, flag or file name that says "this
wallet has a decoy". But management needs the real PIN, so a "Hidden wallets", "Auto-wipe" or "Change PIN" screen that
simply asks for the PIN works in a wallet without a decoy and refuses a decoy's PIN. An app with such a screen does not
hide that a decoy exists. The guide describes
[the options and what they cost](docs/GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong).

> [!TIP]
> **Turn your phone off before a border or a checkpoint.** Until it is unlocked again, every app's data stays
> encrypted by the screen lock. It costs nothing and helps more than any app can.

The threat model in full: [SPEC.md, Appendix A](docs/SPEC.md#appendix-a-threat-model-and-requirements).

## Quick start

**Want to see it first?** Run the [Flutter demo](demo/flutter/README.md) on an emulator or a simulator.

**Adding it to a wallet?** Prebuilt packages are attached to every
[release](https://github.com/dsidxavekko/duress-vault/releases), with SHA-256 sums and build-provenance attestations:

| Platform | Package | Requirements |
| --- | --- | --- |
| Android | `duress-android-<version>.aar` + JNA | `minSdk` 24 · arm64-v8a, armeabi-v7a, x86_64 |
| iOS | `duress-ios-<version>.zip` (local Swift package) | iOS 15+ · device and simulator |
| Flutter / Dart | `duress-dart-<version>.zip` (path dependency) | Dart 3.10+ · Android, iOS, macOS, Linux |
| Rust | `crates/duress-core` from this repository | Rust 1.89+ (1.98+ when building for Android) |

```kotlin
// Kotlin: create once, then unlock with whatever PIN the user types. Never on the UI thread: this takes 750 ms or more
val dir = File(context.noBackupFilesDir, "s").apply { mkdirs() }   // no backup: a restored copy undoes a panic PIN
val file = File(dir, "c7")
val vault = withContext(Dispatchers.IO) {
    val secret = DeviceSecret.get(file)
    try { Vault.withFile(file.path, VaultConfig(deviceSecret = secret)) } finally { secret.fill(0) }
}
var session: Session? = null
try {
    withContext(Dispatchers.IO) {
        if (!vault.isInitialized()) vault.create(CreateConfig(KdfConfig()), realPin, Profile(seed, settingsJson)).wipe()
        session = try { vault.unlock(pin) } catch (e: DuressException.InvalidPin) { null }
    }
} catch (e: Exception) {
    session?.wipe()   // cancelled during the unlock (the screen is gone): nobody else gets this session
    vault.close()     // on every error: do not leave the vault's keys in memory
    throw e
}
if (session == null) showWrongPin() else showWallet(session.profile())   // real or decoy: shown the same way

// When the wallet locks or goes to the background:
session?.wipe()
vault.close()
```

<details>
<summary>Swift, Dart and Rust</summary>

```swift
// Swift, in an actor or a background task: this takes 750 ms or more.
// `path` is in a directory of its own with isExcludedFromBackup set (docs/GETTING-STARTED.md, 4.2)
let vault = try Vault.withFile(path: path, config: VaultConfig(deviceSecret: try DeviceSecret.get(vaultFile: path)))
defer { vault.wipe() }  // an open session keeps working without it
if try !vault.isInitialized() {
    let admin = try vault.create(config: CreateConfig(kdf: KdfConfig()), primaryPin: realPin,
                                 profile: Profile(secret: seed, settings: settingsJson))
    admin.wipe()
}
let session: Session?
do { session = try vault.unlock(pin: pin) } catch DuressError.InvalidPin { session = nil }
if let session { showWallet(try session.profile()) } else { showWrongPin() }

// Keep `session` while the wallet is open. When it locks or goes to the background:
session?.wipe()
```

```dart
// Dart: vault calls run Argon2id, so keep them off the UI isolate
final profile = await Isolate.run(() {
  final vault = Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret));
  try {
    final session = vault.unlock(pin: pin);
    try {
      return session.profile();
    } finally {
      session.wipe(); // nothing else wipes it once this isolate has ended
    }
  } on InvalidPinDuressException {
    return null;
  } finally {
    vault.dispose();
  }
});
```

```rust
// Rust
use duress_core::{check_pins, CreateOptions, FileStorage, Profile, Vault, VaultOptions};

// The directory holds only the vault and is excluded from backups.
let vault = Vault::new(FileStorage::new("files/s/c7"), VaultOptions {
    device_secret: Some(secret_from_keystore()),
    ..Default::default()
});
// The vault itself refuses only equal PINs. In an app, show what is wrong and ask for another PIN.
assert!(!check_pins(&[b"482915", b"135791"], &[b"246802"]).iter().any(|p| p.rule.is_blocking()));
let mut admin = vault.create(CreateOptions::default(), b"482915", Profile::new(real_seed, settings))?;
let decoy = admin.add_decoy(b"135791", Profile::new(decoy_seed, decoy_settings))?;
// Only after a warning and a check of some words of the recovery phrase: this PIN destroys the real profile.
admin.add_panic(b"246802", decoy, &[])?;

let session = vault.unlock(pin)?; // does not reveal which profile is open
```

</details>

Add decoys and panic PINs from a management session opened with the real PIN:

```kotlin
// The vault itself refuses only equal PINs. Show what is wrong and ask for another PIN.
if (checkPins(listOf(realPin, decoyPin), listOf(panicPin)).any { it.blocking }) return
val admin = vault.openAdmin(realPin)
try {
    val decoyId = admin.addDecoy(decoyPin, Profile(decoySeed, decoySettingsJson))
    admin.addPanic(panicPin, decoyId, alsoWipe = emptyList())   // only after a warning and a check of the recovery phrase
} finally {
    admin.wipe()
}
```

PINs have at least six digits, and a panic PIN must not be a [typing error
away](docs/INTEGRATION.md#3-ui-behaviour-r14) from the real one. **Next:** the [getting-started
guide](docs/GETTING-STARTED.md) walks through install, the device secret, unlocking, settings, SDK databases and
management in all three mobile languages.

**Working with a coding agent?** Open the cloned repository in it and ask *"What do I do here?"* in your language. The
[root instructions](AGENTS.md) guide the first conversation, and the [walkthrough](docs/AI-INTEGRATION.md) has a prompt
to copy. Use a disposable test app and synthetic data.

## Check your integration

Most leaks in existing wallets were **outside** the encrypted store: a settings flag, a file name, a screen that
differs, a keyboard that learns the PIN. So the library ships an integration checker that gives one pass/fail
verdict:

| Part | Where it runs | What it catches |
| --- | --- | --- |
| [Static scan](tools/duress-check/README.md) | The wallet's source tree | Profile flags in preferences, revealing file and key names, logs, clipboard, OS backups, PIN fields that learn |
| PIN scenario | The app on a device (Dart, Kotlin) | Real, duress, wrong and panic PINs through the app's own flow; after a panic the real PIN looks wrong; nothing outside the vault depends on the open profile |
| Timing check | The app on a device (Dart, Kotlin) | Unlock time, from tap to screen, that gives the outcome away |

```bash
python3 tools/duress-check/duress_check.py --all --device-report device.log path/to/wallet
```

Use the [validation guide](docs/VALIDATION.md#collect-integration-evidence) to collect both device
reports from the same run. The Android emulator and iOS simulator jobs exercise the Flutter demo.
Check the workflow result for the commit you plan to use.

For an existing wallet, start with the [integration prompt](docs/AI-INTEGRATION.md#integrate-an-existing-app)
and review the [decisions for the wallet team](docs/AGENTS.md#stop-and-ask-the-human).

## Documentation

| I want to… | Read |
| --- | --- |
| Add duress PINs to my wallet | [Getting started](docs/GETTING-STARTED.md), then the [integration checklist](docs/INTEGRATION.md) |
| Look up a call or an error | [API reference](docs/API.md) |
| Review the design and the cryptography | [Architecture](docs/ARCHITECTURE.md) · [Specification](docs/SPEC.md) · [Assurance case](docs/ASSURANCE.md) |
| Build, test or contribute | [Development](docs/DEVELOPMENT.md) · [Contributing](CONTRIBUTING.md) |
| See everything | [Documentation index](docs/README.md) |

## Status

| | |
| --- | --- |
| **Version** | [`v0.1.0-alpha.11`](https://github.com/dsidxavekko/duress-vault/releases) (pre-release) · [changelog](CHANGELOG.md) |
| **Specification** | v0.1 draft · test vectors checked by an independent Python reader written from the spec alone |
| **Testing** | Unit, model-based and property tests · continuous fuzzing · statistical timing tests · [v1 compatibility checks](docs/VALIDATION.md#compare-readers-and-writers) |
| **Devices** | Pixel 10 Pro, Redmi Note 11, Redmi Note 12, Nothing Phone 2a Plus; iOS on the simulator (no physical iPhone yet) |
| **Audits** | Several AI audits, confirmed findings fixed or documented · no independent professional audit yet; one is planned, subject to funding |
| **Project health** | OpenSSF Best Practices silver and Baseline level 2 (self-assessed) · every change to `main` through a pull request |
| **In wallets** | First integration into a native Android wallet, by the author of this library; wallet partners wanted |
| **Next** | Wallet feedback, a Flutter plugin, the external audit ([roadmap](docs/ROADMAP.md)) |

[![Mobile](https://github.com/dsidxavekko/duress-vault/actions/workflows/mobile.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/mobile.yml)
[![Fuzz](https://github.com/dsidxavekko/duress-vault/actions/workflows/fuzz.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/fuzz.yml)
[![CodeQL](https://github.com/dsidxavekko/duress-vault/actions/workflows/codeql.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/codeql.yml)
[![OSV-Scanner](https://github.com/dsidxavekko/duress-vault/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/osv-scanner.yml)
[![Releases: build provenance attested](https://img.shields.io/badge/releases-build%20provenance%20attested-2ea44f)](docs/GETTING-STARTED.md#3-install)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/17664/baseline)](https://www.bestpractices.dev/projects/17664)
[![MSRV](https://img.shields.io/badge/MSRV-1.89-orange?logo=rust)](https://github.com/dsidxavekko/duress-vault/blob/main/Cargo.toml)

## Contributing

Issues and pull requests are welcome, and so is feedback from wallet teams, especially on where decoy management
should live in the UI ([the options so far](docs/GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong)). Build and
test instructions, the repository layout, the coding standards and the rules for changes (tests with every change,
no warnings): [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Who decides what: [GOVERNANCE.md](GOVERNANCE.md).
Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Security issues go through
[private reporting](SECURITY.md), never a public issue.

## License

At your option, [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE). Unless you state otherwise, any contribution you
submit for inclusion is dual licensed as above, without additional terms.
