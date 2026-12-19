<div align="center">

# duress-vault

**Decoy and panic PINs for any crypto wallet, done once and done right.**

[![CI](https://github.com/dsidxavekko/duress-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/ci.yml)
[![Mobile](https://github.com/dsidxavekko/duress-vault/actions/workflows/mobile.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/mobile.yml)
[![Fuzz](https://github.com/dsidxavekko/duress-vault/actions/workflows/fuzz.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/fuzz.yml)
[![CodeQL](https://github.com/dsidxavekko/duress-vault/actions/workflows/codeql.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/codeql.yml)
[![OSV-Scanner](https://github.com/dsidxavekko/duress-vault/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/osv-scanner.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.89-orange?logo=rust)](https://github.com/dsidxavekko/duress-vault/blob/main/Cargo.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dsidxavekko/duress-vault/badge)](https://scorecard.dev/viewer/?uri=github.com/dsidxavekko/duress-vault)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17664/badge)](https://www.bestpractices.dev/projects/17664)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/17664/baseline)](https://www.bestpractices.dev/projects/17664)
[![Release](https://img.shields.io/github/v/release/dsidxavekko/duress-vault?include_prereleases&label=release)](https://github.com/dsidxavekko/duress-vault/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Rust core · Kotlin · Swift · Dart / Flutter · Python

[Getting started](docs/GETTING-STARTED.md) ·
[Integration checklist](docs/INTEGRATION.md) ·
[API](docs/API.md) ·
[Specification](docs/SPEC.md) ·
[Roadmap](docs/ROADMAP.md)

</div>

> [!WARNING]
> **Not audited yet.** The library and its specification (v0.1, draft) are ready for prototypes, reviews and test
> builds, not for protecting real funds. An external audit is planned.

## Why

Someone stops you at a border, at a checkpoint or on the street and says: *"Unlock your wallet. Show me."*
Refusing can be dangerous.

With duress-vault, a wallet app gives you more than one PIN:

| PIN | What opens | What else happens |
| --- | --- | --- |
| 🔑 **Real PIN** | Your real wallet | Nothing |
| 🎭 **Duress PIN** | A decoy: a complete, normal-looking wallet with its own balance, history and settings | Nothing |
| 🔥 **Panic PIN** | The same decoy | The real wallet on this phone is silently destroyed. Your money is safe: you restore it later from your seed backup |

**Nobody can tell there is anything more.** Every PIN takes the same time and leads to the same screens. On the
phone the data is one file of fixed size that looks the same with one wallet or four. There is no setting, flag or
file name that says "this wallet has a decoy".

Several wallets already have something like this, but each team built its own, and a review of open-source
implementations found ways to tell the decoy apart in most of them. duress-vault is one shared, open, carefully
tested implementation that any wallet (Bitcoin, Monero, Zcash or any other) can plug in.

| Setup | Lock screen | Duress PIN | Real PIN | Panic PIN | Real PIN after panic |
| --- | --- | --- | --- | --- | --- |
| ![Setup](docs/demo/demo-1-setup.png) | ![Lock screen](docs/demo/demo-2-lock.png) | ![Duress PIN](docs/demo/demo-3-duress-pin.png) | ![Real PIN](docs/demo/demo-4-real-pin.png) | ![Panic PIN](docs/demo/demo-5-panic-pin.png) | ![Real PIN after panic](docs/demo/demo-6-real-pin-after-panic.png) |

<sub>The [Flutter demo](demo/flutter/README.md) on the iOS simulator: one lock screen, three PINs. After the panic
PIN, the real PIN is just a wrong PIN.</sub>

## How it works

The [alpha.10 packages](https://github.com/dsidxavekko/duress-vault/releases/tag/v0.1.0-alpha.10)
and quick start use **format v1**. This branch also includes an [experimental v2 API](docs/API.md#experimental-v2)
for changing a profile’s own PIN. Migration is explicit and one-way. Alpha.10 and older cannot open a migrated file.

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

- **One fixed-size file** (16,637 bytes) with four equal encrypted slots. Empty slots are random bytes, so a vault
  with one profile looks exactly like a vault with four.
- **One Argon2id (64 MiB) per attempt**, then every slot is tried, so the work never depends on the outcome. Every
  attempt is padded to a minimum time, and the file is re-encrypted on every write.
- **A device secret** from the phone's secure hardware (Android Keystore / StrongBox, iOS Secure Enclave) binds the
  file to the phone: a copied file cannot be brute-forced elsewhere, and the wrong-PIN counter in its header cannot
  be edited without the secret.
- **The app is never told which profile opened.** `unlock(pin)` returns a session, not a "this is the decoy" flag,
  so the app cannot accidentally behave differently.
- **The wipe is one atomic write.** A panic PIN wipes the real profile in the same write that opens the decoy; only
  if the app is killed during the attempt's key derivation (well under a second) does that write not happen, and
  then nothing is shown either ([SPEC §7](docs/SPEC.md#7-panic-r9)).
- **Decoys from your main seed** via BIP-85 at Coldcard's indexes: a decoy restores from the same backup (but
  whoever later gets the main seed can prove the decoy came from it; use an independent seed where that matters).
- **Secrets are wiped from memory** on the Rust side: derived keys and profiles on drop, and every Rust heap block
  (including UniFFI's copies) before it is freed. Byte arrays handed to the app are its own to wipe, strings cannot
  be wiped at all, and stack temporaries are not reached ([INTEGRATION.md §2](docs/INTEGRATION.md#2-what-to-store-and-where)).

The full design, with every decision, is in the [specification](docs/SPEC.md).

## Start with an AI coding agent

Open the cloned repository folder in a coding agent — Claude Code, Codex, Cursor, GitHub Copilot,
Gemini CLI or another one — and ask **“What do I do here?”** in your language. The
[root instructions](AGENTS.md) guide the first conversation. Claude Code (through `CLAUDE.md`),
Codex, Cursor and GitHub Copilot read them on their own; in Gemini CLI and other agents, ask the
agent to read `AGENTS.md` first. You can try the Flutter demo, integrate an existing app or work on the Rust
library. The first demo source check needs only Python 3.10+.

[Follow the steps or copy the integration prompt](docs/AI-INTEGRATION.md). Use a disposable
test app and synthetic data.

## Quick start

Prebuilt packages for Android, iOS and Flutter are attached to every
[release](https://github.com/dsidxavekko/duress-vault/releases), with SHA-256 sums and build-provenance
attestations:

| Platform | Package | Requirements |
| --- | --- | --- |
| Android | `duress-android-<version>.aar` + JNA | `minSdk` 24 · arm64-v8a, armeabi-v7a, x86_64 |
| iOS | `duress-ios-<version>.zip` (local Swift package) | iOS 15+ · device and simulator |
| Flutter / Dart | `duress-dart-<version>.zip` (path dependency) | Dart 3.10+ · Android, iOS, macOS, Linux |
| Rust | `crates/duress-core` from this repository | Rust 1.89+ |

```kotlin
// Kotlin: create once, then unlock with whatever PIN the user types
val vault = Vault.withFile(File(dir, "c7").path, VaultConfig(deviceSecret = DeviceSecret.get(context)))
if (!vault.isInitialized()) vault.create(CreateConfig(KdfConfig()), realPin, Profile(seed, settingsJson))

val session = try { vault.unlock(pin) } catch (e: DuressException.InvalidPin) { null }
if (session == null) showWrongPin() else showWallet(session.profile())   // real or decoy: shown the same way
```

<details>
<summary>Swift, Dart and Rust</summary>

```swift
// Swift
let vault = try Vault.withFile(path: path, config: VaultConfig(deviceSecret: try DeviceSecret.get()))
if try !vault.isInitialized() {
    _ = try vault.create(config: CreateConfig(kdf: KdfConfig()), primaryPin: realPin,
                         profile: Profile(secret: seed, settings: settingsJson))
}
do {
    showWallet(try vault.unlock(pin: pin).profile())
} catch DuressError.InvalidPin {
    showWrongPin()
}
```

```dart
// Dart: vault calls run Argon2id, so keep them off the UI isolate
final profile = await Isolate.run(() {
  final vault = Vault.withFile(path: path, config: VaultConfig(deviceSecret: secret));
  try {
    return vault.unlock(pin: pin).profile();
  } on InvalidPinDuressException {
    return null;
  }
});
```

```rust
// Rust
use duress_core::{CreateOptions, FileStorage, Profile, Vault, VaultOptions};

let vault = Vault::new(FileStorage::new("files/s/c7"), VaultOptions {
    device_secret: Some(secret_from_keystore()),
    ..Default::default()
});
let mut admin = vault.create(CreateOptions::default(), b"482915", Profile::new(real_seed, settings))?;
let decoy = admin.add_decoy(b"135791", Profile::new(decoy_seed, decoy_settings))?;
admin.add_panic(b"246802", decoy, &[])?;

let session = vault.unlock(pin)?; // does not reveal which profile is open
```

</details>

Add decoys and panic PINs from a management session opened with the real PIN:

```kotlin
val admin = vault.openAdmin(realPin)
val decoyId = admin.addDecoy(decoyPin, Profile(decoySeed, decoySettingsJson))
admin.addPanic(panicPin, decoyId, alsoWipe = emptyList())   // only after a backup warning
```

PINs have at least six digits. **Next:** the [getting-started guide](docs/GETTING-STARTED.md) walks through install,
the device secret, unlocking, settings, SDK databases and management in all three mobile languages.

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

## What it protects against, and what it does not

| ✅ Protects against | ❌ Does not protect against |
| --- | --- |
| Someone who forces you to unlock the phone and the wallet | A forensic lab with long access to a seized phone |
| Someone who copies the app's files and inspects them | Spyware or malware already running on the phone |
| Someone who measures how long an unlock takes | An attacker who already knows your real balance or xpub |
| Brute force of a copied vault file (with the device secret) | Losing the phone *and* the seed backup |

> [!TIP]
> **Turn your phone off before a border or a checkpoint.** Until it is unlocked again, every app's data stays
> encrypted by the screen lock. It costs nothing and helps more than any app can.

The threat model in full: [SPEC.md, Appendix A](docs/SPEC.md#appendix-a-threat-model-and-requirements).

## Documentation

| I want to… | Read |
| --- | --- |
| Add duress PINs to my wallet | [Getting started](docs/GETTING-STARTED.md) → [Integration checklist](docs/INTEGRATION.md) |
| Integrate into an existing native Android wallet | [Android step by step](docs/ANDROID.md) |
| Run a file-backed Swift example | [Swift session lifecycle](docs/IOS.md) |
| Check build tools or diagnose a CI failure | [Build prerequisites and doctor JSON](docs/VALIDATION.md#read-a-doctor-report) · [Troubleshooting](docs/VALIDATION.md#diagnose-a-failure) |
| Check v1 compatibility or rehearse a release | [Validation guide](docs/VALIDATION.md) · [Package installation tests](docs/VALIDATION.md#test-a-clean-installation) |
| Let a coding agent do the integration | [Instructions for agents](docs/AGENTS.md) |
| Look up a call or an error | [API reference](docs/API.md) |
| Review the cryptography and the file format | [Specification](docs/SPEC.md) · [test vectors](test-vectors/v1) |
| Understand the design and why it is secure | [Architecture](docs/ARCHITECTURE.md) · [Assurance case](docs/ASSURANCE.md) |
| Build, test or contribute | [Development](docs/DEVELOPMENT.md) · [Governance](GOVERNANCE.md) · [Code of conduct](CODE_OF_CONDUCT.md) |
| See what changed in each release | [Changelog](CHANGELOG.md) |
| Know what comes next | [Roadmap](docs/ROADMAP.md) |
| Report a vulnerability | [Security policy](SECURITY.md) |

## Status

| | |
| --- | --- |
| **Version** | [`v0.1.0-alpha.10`](https://github.com/dsidxavekko/duress-vault/releases) (pre-release) · [changelog](CHANGELOG.md) |
| **Specification** | v0.1 draft · test vectors checked by an independent Python reader written from the spec alone |
| **Testing** | Unit, model-based and property tests · continuous fuzzing · statistical timing tests · [v1 compatibility checks](docs/VALIDATION.md#compare-readers-and-writers) |
| **Devices** | Pixel 10 Pro, Redmi Note 11, Redmi Note 12, Nothing Phone 2a Plus; iOS on the simulator (no physical iPhone yet) |
| **Reviews** | One external code review and five internal security reviews, all findings fixed · external audit planned |
| **Project health** | OpenSSF Best Practices silver · OpenSSF Baseline level 1 · every change to `main` through a pull request |
| **In wallets** | First integration into a native Android wallet; wallet partners wanted |

## Contributing

Issues and pull requests are welcome, and so is feedback from wallet teams, especially on where decoy management
should live in the UI ([open question](docs/GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong)). Build and
test instructions, the repository layout, the coding standards and the rules for changes (tests with every change,
no warnings): [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Who decides what: [GOVERNANCE.md](GOVERNANCE.md).
Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Security issues go through
[private reporting](SECURITY.md), never a public issue.

## License

At your option, [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE). Unless you state otherwise, any contribution you
submit for inclusion is dual licensed as above, without additional terms.
