# duress-vault

[![CI](https://github.com/dsidxavekko/duress-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/ci.yml)
[![Mobile](https://github.com/dsidxavekko/duress-vault/actions/workflows/mobile.yml/badge.svg)](https://github.com/dsidxavekko/duress-vault/actions/workflows/mobile.yml)

An open plausible-deniability vault library for wallets (independent of the blockchain):

- the **real PIN** opens the real profile;
- a **duress PIN** opens a decoy — a complete profile with its own settings;
- a **panic PIN** silently overwrites the real profile with random bytes and opens the decoy.

## In plain words

Imagine someone grabs you on the street, or a guard at a border stops you, and says: "Unlock your crypto wallet
and show me what is in it." Refusing can be dangerous.

This library lets a wallet app give you more than one PIN:

- **Your real PIN** opens your real wallet, as usual.
- **A second PIN (the duress PIN)** opens a *decoy* — a normal-looking wallet, usually holding a small amount of
  money, with its own history and settings. You hand it over, and the attacker sees an ordinary wallet.
- **A third PIN (the panic PIN)** does the same, but also quietly destroys the real wallet on the phone. Your money
  is not lost: you restore it later from your seed phrase backup.

The important part is that **nobody can tell** that there is anything more. Whichever PIN you enter, the app looks
the same and takes the same time to open; the data on the phone is one file of a fixed size that looks the same
whether it holds one wallet or several. There is no setting, file name or flag that says "this wallet has a decoy".

Several wallets already have something similar, but each built its own, and our review found ways to tell the
decoy apart in most of them. This project is one shared, open implementation that any wallet (Bitcoin, Monero,
Zcash or anything else) can plug in, so the protection is done once, carefully, and checked by many people.

What it does **not** protect against: a forensic lab that takes your phone apart, spyware already on the phone, or
an attacker who already knows exactly how much money you have. Without the optional device secret (a key kept in the
phone's secure hardware), someone who can replace the vault file can also reset or max out its wrong-PIN counter;
wallets should set the device secret. One habit helps against data extraction more than any app can: turn the
phone off before a checkpoint or a border, so that its data stays locked until you unlock it again.

## For wallet teams

Start with [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md) (install, step-by-step code for Kotlin, Swift and
Dart, pitfalls), then the checklist [docs/INTEGRATION.md](docs/INTEGRATION.md). Every call and error:
[docs/API.md](docs/API.md).

## Details

The file format is described in [docs/SPEC.md](docs/SPEC.md) (v0.1, draft, not audited).

**How to build and test, device measurements and known limitations: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md);
where the project is going: [docs/ROADMAP.md](docs/ROADMAP.md).**

> Not audited. Do not protect real funds with it yet.

Found a vulnerability? Please report it privately: [SECURITY.md](SECURITY.md).

Prebuilt packages (Android AAR, iOS Swift package, Dart/Flutter package) are attached to
[GitHub Releases](https://github.com/dsidxavekko/duress-vault/releases) as pre-releases, with SHA-256 sums and build
provenance attestations.

## Layout

| Path | Contents |
| --- | --- |
| `crates/duress-core` | Rust core: format, KDF, unlocking, panic, profile management, BIP-85 |
| `crates/duress-ffi` | UniFFI bindings (Kotlin, Swift, Python, Dart), UniFFI 0.31.2 |
| `crates/duress-dart-gen` | Dart bindings generator using uniffi-dart (pinned to a `main` commit after tag `v0.2.1+v0.31.2` with buffer-ownership fixes) |
| `demo/flutter` | Flutter demo: real, duress and panic PINs on one screen, device secret; end-to-end test on Android and iOS ([screenshots](demo/flutter/README.md)) |
| `ios/` | Swift package with an XCFramework (iPhone + simulator) and tests; `scripts/build-ios.sh` builds the libraries and generates Swift |
| `android/` | Android library (Gradle) with Kotlin bindings and instrumented tests; `scripts/build-android.sh` builds the `.so` files and generates Kotlin |
| `dart/duress` | Dart package: `pubspec`, Native Assets build hook (Android, iOS, macOS), tests; generated code and libraries are not in git |
| `scripts/gen-bindings.sh` | Builds `duress-ffi` and generates bindings into `bindings/` and `dart/duress` (not in git) |
| `tests/python` | Smoke tests of the generated Python bindings; interop with the independent reader |
| `test-vectors/v1` | Format test vectors for checking other implementations (see SPEC §11) |
| `docs/SPEC.md` | Specification of the format and the unlock algorithm, decisions, threat model |
| `docs/GETTING-STARTED.md` | Guide for wallet teams: install, step-by-step code (Kotlin, Swift, Dart), pitfalls |
| `docs/API.md` | API reference of the bindings, with error handling |
| `docs/ANDROID.md` | Step by step: integrating into an existing native Android wallet (written from a real integration) |
| `docs/AGENTS.md` | Instructions for coding agents that integrate the library into a wallet: rules, decisions to ask, plan, definition of done |
| `docs/ROADMAP.md` | What comes next: integration kit (checker, adapters, UI components, agent instructions), audit |
| `docs/INTEGRATION.md` | Wallet integration checklist: device secret, OS metadata, UI, backups |
| `reference/python` | Independent pure-Python reader written from SPEC only (tests only) |
| `fuzz/` | cargo-fuzz targets (nightly Rust; separate workspace) |

On the Rust side every heap block is zeroed before it is freed, including the copies UniFFI makes of PINs,
`secret`, `settings` and keys. The arrays the app receives on the Kotlin/Swift/Python/Dart side are its own copies,
which the app wipes when done (`docs/INTEGRATION.md` §2).

Dart bindings are generated by [uniffi-dart](https://github.com/Uniffi-Dart/uniffi-dart) (MIT, "experimental"). It
targets one uniffi-rs release, so `duress-ffi` is pinned to UniFFI `=0.31.2`; upgrade both together.

## Short example

```rust
use duress_core::{CreateOptions, FileStorage, Profile, Vault, VaultOptions};

let vault = Vault::new(FileStorage::new("files/c7"), VaultOptions {
    device_secret: Some(secret_from_keystore()), // R13: hardware-backed device secret
    ..Default::default()
});
let mut admin = vault.create(CreateOptions::default(), b"482915", Profile::new(real_seed, settings))?;
let decoy = admin.add_decoy(b"135791", Profile::new(decoy_seed, decoy_settings))?;
admin.add_panic(b"246802", decoy, &[])?;

let session = vault.unlock(pin)?; // the session does not reveal which profile is open
```

PINs must have at least 6 digits (SPEC §10.2). A decoy can be derived from the main seed with BIP-85
(`duress_core::bip85`); the indexes are compatible with Coldcard.

## Development

Rust 1.89 or newer. CI (`.github/workflows`) runs everything below, plus the Android emulator and iOS simulator tests.

```bash
cargo test
```

```bash
scripts/gen-bindings.sh && python3 tests/python/test_bindings.py
```

```bash
cd dart/duress && dart pub get && dart test
```

Independent Python reader against the test vectors, and file compatibility in both directions:

```bash
python3 -I reference/python/check_vectors.py
```

```bash
python3 tests/python/test_interop.py
```

Test-vector checks, including byte-for-byte regeneration:

```bash
cargo test -p duress-core --features insecure-test-rng
```

```bash
cargo run -p duress-core --example gen_vectors --features insecure-test-rng
```

Besides the regular tests there are:
- `tests/model.rs` — a model-based property test: random sequences of management actions and unlocks are checked
  against a reference model (the real profile disappears only after a panic PIN; panic wipes exactly its targets);
- property tests of slot and header parsing on random and corrupted data (`src/format.rs`);
- `cargo-fuzz` targets in `fuzz/` (nightly): the slot decoder, the header parser, and crafted vault files followed
  by unlocks and management calls.

Android, iOS and the Flutter demo: see [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#how-to-run-everything).

## License

At your option: [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
