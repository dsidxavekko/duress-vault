# Assurance case

[← All documentation](README.md)

> **For:** auditors, reviewers and wallet teams deciding whether to rely on the library. **You get:** the argument
> that duress-vault meets its security requirements, and the evidence for each part.
>
> The library has **not** been audited yet; this document is the argument the audit will test. Requirements
> (R1–R14), threats (A1–A5) and user goals (G1–G4) are defined in [SPEC.md Appendix A](SPEC.md#appendix-a-threat-model-and-requirements).

This evidence covers **format v1**. The [v2 preview](SPEC.md#experimental-v2-profile-pin-rotation)
has an independent Python writer and reader, and migration, recovery after a killed process and unlock timing were checked on two phones
([DEVELOPMENT.md](DEVELOPMENT.md#format-v2-on-a-phone-2026-12-25)). It still needs a format review by people and a real iPhone.

## 1. Claim

Used as the integration guide describes, duress-vault lets a person under coercion open a plausible decoy wallet
or silently destroy the real one, without the attacker being able to tell from the app or the vault file whether
another profile exists (G1–G3), and without the person losing their own funds by mistake (G4) — against attackers
A1 (street robbery) and A2 (inspection at a checkpoint), and partly A3.

The claim has conditions. The vault is opened with a device secret. The app follows the guide, and **no screen of the
app treats a decoy differently from a wallet without a decoy.** The last one fails as soon as an app has a management
screen (hidden wallets, auto-wipe, "Change PIN" in v1) that only asks for the PIN: `open_admin` accepts the only PIN of
a wallet without a decoy and refuses a decoy's. Such an app does not hide that a decoy exists (G2). "Funds" in G4 means
funds that the seed backup restores.

## 2. Threat model

| | Attacker | In scope | What the library does |
| --- | --- | --- | --- |
| A1 | Street robber, minutes, forces an unlock | Yes | Decoy and panic PINs that look and feel like the real one |
| A2 | Checkpoint, browses the phone, knows duress modes exist | Yes, under the conditions in §1 | The library puts nothing outside the encrypted file that reveals profiles; the same number of writes and the same minimum time for every outcome (§4.1) |
| A3 | Knows the xpub or expected balance | Partly | A decoy cannot fool them; a panic PIN destroys the real profile |
| A4 | Forensic lab with the seized phone | No | Without `D` and the PIN the file reveals no structure; deeper forensic resistance is future work |
| A5 | Malware on the device | No | Out of scope; nothing a library can do |

Assumptions: the device secret `D` is kept in hardware-backed storage (R13); the storage never rolls the file back
to an older version (SPEC §9); the app follows the integration guide (no per-profile state outside the vault,
manual PIN confirmation, no difference between a decoy and a wallet without one).

## 3. Trust boundaries

Described in [ARCHITECTURE.md](ARCHITECTURE.md#trust-boundaries): app → library (FFI arguments), library → storage
(the vault file, which an attacker may read or replace), the device secret, library → app (the session), and the
build and release path. Every input that crosses a boundary into the library is untrusted and validated.

## 4. Arguments, with evidence

### 4.1 Nothing reveals whether other profiles exist (G2; R1, R2, R7, R11, R12)

- **File size hides the profile count.** Fixed size (16,637 bytes) for any number of profiles; empty slots are random bytes of
  the same length as encrypted ones; the whole file is re-encrypted with a fresh nonce on every write, so with a
  device secret two copies do not show which slot changed (without one they do, SPEC §9). *Evidence:* SPEC §2–3;
  `tests/vault.rs` (sizes, file changes on every write); test vectors read by an independent implementation.
- **Every completed attempt scans all slots.** One Argon2id, then all four slots tried without early exit; one write
  before and exactly one after; the same minimum time for success and failure. *Evidence:* SPEC §5; statistical
  timing test (Welch's t across real, duress, panic and wrong PINs) in CI, which fails when padding is skipped for
  one outcome. The minimum time is a floor, not constant time: a panic decrypts one slot more, and the floor hides that
  only while it is longer than the slowest unlock on the phone, which the app has to ensure. *Evidence for the app:* the same test through the app's UI on Android and iOS, which fails on a planted 25 ms delay.
- **The library keeps no "duress" state.** The session does not expose its kind, and nothing is stored outside the
  slots. *Evidence:* API (`Session` has no kind); the PIN scenario check (15 checks, 16 with a restart as in the demo, including the app's files and
  settings) run by the demo and by a real wallet.

### 4.2 Secrets cannot be recovered without the PIN (G1; R3, R5, R13)

- PINs exist only as Argon2id inputs (64 MiB, t = 3), keyed with a secret derived from `D`. PINs and the
  key of the real profile's own slot are never stored in clear or in another slot. The keys of the other slots are stored
  inside encrypted slots: all of them in the real profile's directory, and a decoy's in the panic PINs that open it. So
  whoever opens the real profile can open every slot, also in an older copy of the file. *Evidence:* SPEC §3.1 and §4; RFC test vectors for the primitives in the independent reader.
- Authenticated encryption (XChaCha20-Poly1305) on both layers; any failure is `Corrupt`, never "no PIN set"
  (fail closed). *Evidence:* tampering tests, fuzzing of the parser and of whole operation sequences on crafted
  files (`fuzz/`).
- An attempt counter written before the PIN check (so a crash cannot uncount a guess) and an optional wipe after N
  failures. *Evidence:* `tests/attempt_counter.rs`, `tests/locking.rs` (two processes count every attempt).

### 4.3 Panic destroys the real profile and nothing else (G4; R9)

- The wipe and the opening of the decoy are one atomic write: either the old file or the new one exists. If the storage
  refuses to write (a full disk), nothing is wiped and no profile opens. A panic
  slot that decrypts but cannot be decoded wipes everything but itself — it fails safe, never open. A panic slot too
  damaged to authenticate cannot be recognised as one: its PIN causes no panic wipe and opens nothing. *Evidence:* SPEC §5–7; the
  model-based property test (256 random action sequences against a reference model), checked with planted bugs.
- Management (adding decoys, changing PINs) needs the real PIN, so a decoy session cannot change the real profile.
  *Evidence:* `open_admin` tests; the FFI test suite.

### 4.4 Secure design principles applied

| Principle | How |
| --- | --- |
| Economy of mechanism | One small Rust core (about 2,100 lines without tests, comments and blank lines); three standard primitives (Argon2id, XChaCha20-Poly1305, HKDF/HMAC-SHA256); no network, no server |
| Fail-safe defaults | Failed authentication does not open a session. Storage errors propagate as `Io`. Default Argon2id memory is 64 MiB with a 750 ms minimum unlock duration. KDF parameters are bounded on read and creation. |
| Complete mediation | Every operation goes through the locked read–check–write path; management re-checks the real PIN |
| Least privilege | A session can write only its own slot; only `open_admin` can change other profiles |
| Separation | The core has no platform code; platform keys (`D`) stay in hardware and enter only as a derived secret |
| Open design | The format, threat model and test vectors are public; an independent reader is written from the spec |
| Psychological acceptability | All three PINs behave the same for the user; the guides keep the UI identical across profiles |

### 4.5 Common implementation weaknesses countered

| Weakness (CWE) | Countermeasure | Evidence |
| --- | --- | --- |
| Memory safety (CWE-119, -416, -787) | Rust; `#![forbid(unsafe_code)]` in the core; hand-written `unsafe` is in two places of `duress-ffi`, both unit-tested: the zeroing allocator (`wipe_alloc.rs`) and the entry point through which the Dart bindings name their isolate (`dart_isolates.rs`), which reads a table that Dart passes by pointer and never frees | Compiler; fuzzing with sanitizers on nightly |
| Untrusted input (CWE-20, -400, -1284) | Exact-length parsing, bounded KDF parameters, profile ids checked to one byte, sizes checked before writing | Property tests, fuzz targets, FFI tests |
| Timing side channels (CWE-208) | Fixed work per attempt, constant padding, AEAD tag checks are constant-time | Statistical timing tests in CI |
| Sensitive data left in memory (CWE-226, -244) | `Zeroize` on keys, secrets and the Argon2id memory blocks; zeroing allocator for FFI copies; Dart scratch buffers zeroed | Allocator and binding tests; `tests/argon2_memory.rs` for the Argon2id blocks |
| Race conditions on the file (CWE-362, -367) | Exclusive cross-process lock; atomic replace (temp file, fsync, rename, fsync directory) | `tests/locking.rs` |
| Weak cryptography (CWE-327, -330) | Modern AEAD and KDF; OS randomness (`getrandom`); 192-bit random nonces | AI audits; RFC vectors |
| Vulnerable dependencies (CWE-1395) | Locked and pinned dependencies, Dependabot, weekly OSV scan, Gradle dependency verification | CI workflows |
| Leaks in the app around the library | Integration guide, static scan, PIN scenario and timing checks for the app | Run in CI on the demo and in a real wallet |

### 4.6 Storage failures and compatibility evidence

The [storage fault tests](../crates/duress-core/tests/storage_faults.rs) inject failures before
replacement. They check that failed creation can be retried and a failed settings edit preserves
the session and stored bytes. An I/O error can also occur after replacement. In that case the
change may already be visible. Follow the [recovery procedure](API.md#recovery-after-an-io-error)
before retrying. The [process interruption tests](../crates/duress-core/tests/recovery.rs) cover
selected exit points. For the v2 preview the [power cut test](../crates/duress-core/tests/power_cut.rs)
lays out the files a cut can leave around every write and opens them again. It trusts the disk to keep
what it has synced, so a cut on a real phone is still untested.

The [released-file and host exchange tests](VALIDATION.md#compare-readers-and-writers) provide
evidence of interoperability for specific examples. The independent Python reader checks the
format separately. A passing package installation verifies only the tested build and runtime paths.

## 5. Residual risks

Stated openly in [SPEC.md §9](SPEC.md#9-limitations-honestly) and the threat model: A4 and A5 are out of scope;
without `D` anyone who can write the file can reset or raise the attempt counter; a storage that restores old copies
rolls the counter back; PIN length is not hidden by the library; without `D` someone who can replace the file and
knows one PIN can re-seal that PIN's slot as another kind; four slots per vault. With `D`, one copy of the file and
one PIN, the kind of that PIN's slot is readable. A management screen, auto-wipe together with decoys, and the number
of SDK files can each reveal that a decoy exists; the guides describe how to avoid it and leave the choice to the
wallet. A panic destroys whatever the seed backup does not restore. The installed app shows that it supports duress
PINs. PIN length, KDF strength and the minimum unlock time are left to the wallet (`duress-check` warns about weak
values). The library has had several AI audits and no independent review by people. The audit of 2026-12-09 had 15
findings, all fixed with regression tests; a static one on 2026-12-10 led to
device secrets being required for decoys, `wipe()` on sessions and corrected documentation
([DEVELOPMENT.md](DEVELOPMENT.md#bugs-found-and-fixed)). An independent professional audit is
planned, subject to funding ([ROADMAP.md](ROADMAP.md)).
