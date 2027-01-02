# Architecture

[← All documentation](README.md)

> **For:** contributors, reviewers and auditors. **You get:** the parts of the software, how data flows through
> them on an unlock, and where the trust boundaries are.
>
> The byte-level format is in [SPEC.md](SPEC.md); why it is secure is in [ASSURANCE.md](ASSURANCE.md); the
> repository layout and build commands are in [DEVELOPMENT.md](DEVELOPMENT.md).

## Components

The diagrams describe **v1**. In the [v2 preview](SPEC.md#experimental-v2-profile-pin-rotation)
four 72-byte key envelopes and a 4-byte count of PIN changes from decoy and panic sessions increase the file size to 16,929 bytes. The
PIN-derived key unwraps a slot’s data key. A session can change its PIN, at most 5 times between two primary unlocks.
A primary PIN change also replaces the data key. A decoy or panic session keeps it, because the directory and the panic
slots hold it, and writes a new envelope and seals the slot of the typed PIN again, so that two copies of the file show the
same change as for the primary.

```mermaid
flowchart TB
  subgraph App["Wallet app (not part of this project)"]
    UI["PIN screen, wallet UI"]
    DS["Device secret D<br/>(Android Keystore / StrongBox,<br/>iOS Secure Enclave)"]
    AppData["Wallet data per profile<br/>(encrypted under storage_key)"]
  end
  subgraph Lib["duress-vault"]
    B["Bindings: Kotlin, Swift, Python (UniFFI),<br/>Dart (uniffi-dart + build hook)"]
    F["duress-ffi<br/>FFI layer, zeroing allocator"]
    C["duress-core (Rust, no unsafe)<br/>format · KDF · unlock · panic · admin · BIP-85"]
    S["Storage: FileStorage (atomic file + lock)<br/>or the app's VaultStorage"]
  end
  V[("Vault file<br/>16,637 bytes, 4 slots")]
  UI -- "PIN" --> B
  DS -- "32-byte secret" --> B
  B --> F --> C --> S --> V
  C -- "Session: profile, storage_key, blob names" --> F --> B --> AppData
```

| Component | Language | Role |
| --- | --- | --- |
| `crates/duress-core` | Rust, `#![forbid(unsafe_code)]` | The whole security logic: the vault format (SPEC §3), Argon2id and key derivation (§4), unlocking with a full slot scan and minimum duration (§5), panic wiping (§7), profile management behind `open_admin`, neutral file names for SDK data (§8), BIP-85 decoy seeds. Platform-independent; its only I/O is the `Storage` trait |
| `crates/duress-ffi` | Rust | Exports the core through UniFFI: records, error mapping, objects (`Vault`, `Session`, `Admin`), a callback interface for app-provided storage. Installs a global allocator that zeroes every heap block before freeing it, so the copies of PINs and secrets made at the FFI boundary do not stay in memory |
| Bindings | Kotlin, Swift, Python, Dart | Generated from `duress-ffi` (never edited by hand). Dart adds a Native Assets build hook that picks the right prebuilt library per platform, and patches that zero argument buffers |
| Integration checks | Python, Dart, Kotlin | `tools/duress-check` (static scan of an app), the PIN scenario and the app-level timing check — they test the *app's* integration, not the library |
| `reference/python` | Python | An independent reader and writer, written from the specification alone; shows that the spec is complete and checks the test vectors |
| `demo/flutter` | Dart | Reference integration used in end-to-end tests on Android and iOS |

## An unlock, step by step

1. The app collects the PIN (manual confirmation, no keyboard learning) and gets the device secret `D` from
   hardware-backed storage.
2. `Vault.unlock(pin)` takes the cross-process lock, reads the file, removes the outer layer with a key derived
   from `D`, increments the attempt counter and writes the file before any PIN work.
3. One Argon2id over the PIN (salted, keyed with `D`) gives the slot key; all four slots are tried in a fixed order.
4. Depending on the slot: the real profile resets the counter; a decoy returns only its own attempt; a panic PIN
   overwrites the real slot (and any others listed) with random bytes and opens its decoy. Every outcome ends in
   exactly one atomic write and waits until the minimum unlock time (750 ms) has passed.
5. The app receives a `Session` that gives the profile's data and keys but never says which kind of profile it is.
   The app opens the wallet data that belongs to that profile, under names and keys derived from the session.

Profile management (adding decoys and panic PINs, changing PINs) goes through `open_admin(pin)`, which runs the
same path and succeeds only for the real PIN. An app that offers it must plan for what a refusal shows
([GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong)).

## Trust boundaries

| Boundary | What crosses it | What protects it |
| --- | --- | --- |
| App → library (FFI) | PINs, the device secret, profile data | The library validates every argument (lengths, ids, KDF limits); copies made on the Rust side are zeroed when freed; the app wipes its own copies (INTEGRATION.md §2) |
| Library → storage | The whole vault file | The file is authenticated encryption end to end (XChaCha20-Poly1305, outer layer and per slot); anything that does not decrypt and parse exactly is `Corrupt` (fail closed); KDF limits stop a planted file from exhausting memory |
| Device secret | `D` from Keystore / Secure Enclave | Hardware-backed; a copied file cannot be unlocked offline without it |
| Library → app (session) | Profile data, storage keys | Nothing in the session reveals the profile kind; the app must not store one outside the vault (the integration checks look for that). A marker inside the profile's encrypted `settings` is allowed ([ANDROID.md §3](ANDROID.md#3-decide-what-goes-into-each-slot)) |
| Build and release | Prebuilt libraries and bindings | Pinned dependencies and actions, dependency verification, reproducible native builds, checksums and build provenance attestations |

What is outside the library's control — the app's own files, settings and UI — is where most leaks in existing
wallets were found; the [integration guide](INTEGRATION.md) and the integration checks cover it.
