# Integrating into a wallet — checklist (R10, R13, R14)

> **For:** wallet developers, before shipping. **You get:** everything *outside* the library that the app must get
> right so it does not undo the protection.

**Contents:** [Device secret](#1-device-secret-r13) · [What to store, and where](#2-what-to-store-and-where) ·
[UI behaviour](#3-ui-behaviour-r14) · [OS backups](#4-os-backups) · [Network](#5-network) ·
[Seed backup](#6-seed-backup-and-the-risk-of-loss-g4) · [Advice for users](#7-limitations-and-advice-worth-telling-the-user)

The library hides the structure of profiles inside the vault file. But most leaks found in existing wallets were
**outside** the vault: flags in settings, file names, a different UI. This document lists what the application has
to do so it does not undo the protection.

Many of these points can be checked automatically with the integration checker, in three parts: the static scan
in [`tools/duress-check`](../tools/duress-check/README.md) on the app's source tree, and on a device the PIN
scenario and the app-level timing check (§3). `duress_check.py --all --device-report <saved test output>` joins them
into one pass/fail verdict; run it before calling an integration done. It is heuristic and does not replace reading
this list.

Both device-secret recipes below are wired into the demo (`demo/flutter`: `MainActivity.kt`, `AppDelegate.swift`)
and checked by its end-to-end test on the Android emulator and the iOS simulator. The Android recipe also passes
on real phones (`keystoreDeviceSecretBindsTheFile` in `android/`: Pixel 10 Pro, Redmi Note 11, Redmi Note 12); the
Secure Enclave recipe so far only on the iOS simulator (`testSecureEnclaveDeviceSecretIsStable` in `ios/`). The
Keychain-only fallback has not been tested on a device.

## 1. Device secret (R13)

Without `device_secret` a copy of the file can be brute-forced offline, and the outer layer is only whitening. The
secret must be 32 bytes, stable across launches and unavailable outside the device. The library therefore refuses
`addDecoy` and `addPanic` on a vault opened without one, unless `VaultConfig.allowWithoutDeviceSecret` is set
(tests, demos, platforms with no hardware-backed storage — then tell the user that decoys are not deniable).

**Android.** An HMAC key in the Android Keystore (StrongBox when available); the secret is an HMAC of a fixed label:

```kotlin
object DeviceSecret {
    private const val ALIAS = "c7"  // neutral name: no "duress"/"decoy"

    // @Synchronized: generating under an alias that already exists REPLACES the key. Two first calls at once
    // (background threads, several isolates) would each generate, and a vault created in between would be sealed
    // to a key that no longer exists — every PIN would then return Corrupt.
    @Synchronized
    fun get(): ByteArray {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!ks.containsAlias(ALIAS)) {
            fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setKeySize(256)
                .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
                .build()   // no setUserAuthenticationRequired: see below
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
            try {
                gen.init(spec(strongBox = true)); gen.generateKey()
            } catch (e: ProviderException) {   // StrongBoxUnavailableException, or a StrongBox without HMAC-SHA256
                gen.init(spec(strongBox = false)); gen.generateKey()
            }
        }
        // The HMAC comes from the key that is in the Keystore now, after any generation.
        val mac = Mac.getInstance("HmacSHA256").apply { init(ks.getKey(ALIAS, null)) }
        return mac.doFinal("duress/v1/device-secret".toByteArray())  // 32 bytes
    }
}
```

`@Synchronized` covers every thread of the process. If the app runs code in several processes (`android:process`),
fetch the device secret in one of them only.

Losing this key loses **every** profile at once: `load` returns `Corrupt` for every PIN (documented, not silent,
but the user must restore from the seed backup). So:

- Do not call `setUserAuthenticationRequired(true)`. Such a key is invalidated when the user removes the screen lock
  or (with the default `setInvalidatedByBiometricEnrollment(true)`) enrols a new fingerprint, and the vault cannot
  be opened any more. The PIN already gates the vault.
- Never delete the alias on an error. A `KeyPermanentlyInvalidatedException` or `UnrecoverableKeyException` means
  the vault is lost on this device: show the restore flow, do not create a new key over the old file.

**iOS.** A P-256 key in the Secure Enclave; the secret is ECDH with a fixed point, then HKDF:

```swift
// enclaveKey is created once and persisted via its dataRepresentation (in the Keychain).
// appPoint is the constant below. Nobody may know its private half.
let peer = try P256.KeyAgreement.PublicKey(x963Representation: appPoint)
let shared = try enclaveKey.sharedSecretFromKeyAgreement(with: peer)
let deviceSecret = shared.hkdfDerivedSymmetricKey(
    using: SHA256.self, salt: Data(), sharedInfo: Data("duress/v1/device-secret".utf8), outputByteCount: 32
).withUnsafeBytes { Data($0) }
```

**The private half of `appPoint` must not exist.** ECDH gives the same result from either side, and the public half of
`enclaveKey` lies in clear inside its `dataRepresentation`. Whoever knows the private half of the fixed point can
compute the device secret from a copy of the Keychain item, without the enclave, and guess the PIN on another computer.
So do not generate a key pair for it, not even one whose private half you intend to throw away. Use this point, whose
x coordinate is a hash (uncompressed, 65 bytes in hex):

```text
04
f6cd380406dca562f273d1048e6f1d2802ba6ba58c22b2442a388fd4dda55d12
daca801b4cb5f0c94ac1e1fc7c6f813d391bc567d0763be24a5278cbc375117c
```

To reproduce it: for `i` = 0, 1, 2, … compute `x = SHA-256("duress/v1/device-secret/app-point" || i)`, where the label
is ASCII without a terminator, `i` is one raw byte and `x` is read as a big-endian number. Take the first `x` below the
field prime `p` for which `x³ − 3x + b` is a square modulo `p` (`b` and `p` are the P-256 constants), and of the two
roots the even `y`. `i` = 0 gives no point; `i` = 1 gives the one above. The first line of this check prints its `x`,
and OpenSSL then restores the even `y` and validates the point:

```bash
x=$(printf 'duress/v1/device-secret/app-point\001' | openssl dgst -sha256 -r | cut -d' ' -f1); echo "$x"
printf '3039301306072a8648ce3d020106082a8648ce3d03010703220002%s' "$x" | xxd -r -p |
  openssl pkey -pubin -inform DER -pubcheck -noout -text -ec_conv_form uncompressed
```

> [!WARNING]
> **If you copied this recipe from 0.1.0-alpha.10 or earlier**, check your fixed key. The demo used one whose private
> half is a published constant (`0x2a` repeated 32 times), and this guide did not say that the private half must be
> unknown. With such a key the vault file and the Keychain item together are enough to guess the PIN off the phone.
> The new point changes the device secret, and the library cannot re-key a vault, so:
>
> - Store the new enclave key under a new Keychain account (the demo uses `se2` instead of `se`). Do not reuse the old
>   key, and do not overwrite or delete the old item during the update.
> - The old vault file then returns `Corrupt` for every PIN. Do not show that as a wrong PIN, and do not create a new
>   vault over the file. If the file is there and only the old account exists, say before asking for a PIN that the
>   wallet has to be restored after this update. The message is the same for every user of the old version, so it says
>   nothing about decoys.
> - The user creates a new vault from the seed backup and sets up any decoys and panic PINs again. Delete the old file
>   and the old Keychain item only after the user has confirmed having the backup and the new vault works.
> - A copy of the old file and item taken earlier can still be attacked. If that may have happened, the funds belong
>   in a wallet with a new seed.

A simpler and weaker option is 32 random bytes in the Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
(not included in backups and not moved to another device). Whoever extracts that item from the phone has the secret.

Create either item once, under a lock (`NSLock`), and never overwrite it: if `SecItemAdd` returns
`errSecDuplicateItem`, another caller stored one first, so load and use that one and drop the new key or bytes.
Otherwise two first calls at once can end up with different secrets. The demo's `DeviceSecret` in
`demo/flutter/ios/Runner/AppDelegate.swift` does both.

The device secret is **the same for all profiles** and does not depend on the PIN — its existence says nothing about
decoys.

## 2. What to store, and where

| What | Rule |
| --- | --- |
| Vault file | One neutral name (e.g. `files/s/c7`), created on first launch even without decoys — then its presence means nothing. In a directory of its own that is excluded from OS backups (§4) |
| Wallet settings (currency, language, network, account list) | **Only** in the profile's `settings`. No `isDuressEnabled`, number of PINs or "last opened profile" in SharedPreferences / UserDefaults |
| Small per-profile state (reminders, tutorial progress, alert switches, which features were used) | In the profile's `settings` as well, not in a preference file or database per profile. A decoy's own file appears the first time the decoy saves anything, so two copies of the app's data, taken before and after, show that a second wallet was used. `settings` is re-encrypted with every write of the vault and never changes the file's size. Mind the limit: `secret` and `settings` together hold at most 3,948 bytes (SPEC §3.1) |
| SDK databases (BDK SQLite, Zcash cache, Monero wallet files) | Name via `session.blob_name("bdk.sqlite")`, encrypt contents with `session.blob_key()`. The same number and roughly the same size of files for every profile; write them in random order (R10, R12) |
| Keystore / Keychain keys | Do not create a per-profile key whose name reveals the profile. One neutral key for the device secret |
| Logs, crash reports, analytics | Never record the profile kind, the unlock outcome or the number of profiles |

**Unlocking alone writes nothing outside the vault.** Opening a profile must not create or change any file of the
app's own: no "first opened" date, no "last seen" time, no cache warmed up on the way to the home screen. Writes
that follow a person's action come later, and go into `settings` where they can (above). The PIN scenario checks this
("app state does not depend on the open profile").

**Wipe the bytes the library hands back.** On the Rust side every heap block is zeroed before it is freed, which
covers the library's own copies of PINs, `secret`, `settings` and keys (`duress-ffi`'s `wipe_alloc`); the Dart
bindings also zero the scratch copies they make of arguments on the way to Rust, including the UTF-8 copy of a
`String` argument (the `String` itself is immutable and stays in the Dart heap, so pass PINs and secrets as
`Uint8List`, never as `String`). The BIP-85 helper wipes the BIP-32 master and child keys it derives before it
returns; key schedules inside the `bitcoin` crate and stack temporaries cannot be reached, and the seed you pass in is
yours to wipe. The Argon2id working memory, which
holds state derived from the PIN, is wiped by the core itself, also without the zeroing allocator. The arrays your code receives or
passes in are copies the platform owns, and only the app can clear them. Hold them as briefly as possible and
overwrite them when done:

> [!NOTE]
> The zeroing allocator becomes the Rust allocator of the whole app. That is harmless when `duress-ffi` is a shared
> library (Android, Dart/Flutter) or the only Rust static library in an iOS app. A binary can have only one global
> allocator, so if your iOS app also links a Rust static library that defines its own (`#[global_allocator]`, for
> example mimalloc), linking fails with duplicate `__rust_alloc` symbols. Build `duress-ffi` from source with
> `--no-default-features` (feature `wipe-alloc` off) and make the allocator you keep zero blocks on free, or the
> library's own copies are no longer wiped. `heapWipingEnabled()` tells which build you linked; assert it in a debug
> build if you rely on the library's allocator. It covers the heap only: values on the stack (such as the
> device-secret array while `Vault` is built) are not reached by any allocator.

| Platform | Type | How to wipe | What it cannot reach |
| --- | --- | --- | --- |
| Kotlin | `ByteArray` | `bytes.fill(0)` | Copies the garbage collector made when it moved the array; `String`s built from the bytes |
| Swift | `Data` | `data.resetBytes(in: 0..<data.count)` on the only reference | Copies made by copy-on-write when the `Data` was shared; `String`s |
| Dart | `Uint8List` | `bytes.fillRange(0, bytes.length, 0)` | Copies the garbage collector made; `String`s |
| Python | `bytes` | Cannot be wiped (immutable) | Use the Python bindings for tools and tests, not to hold real keys |

**Wipe sessions.** A `Session` or `Admin` keeps the profile and its key on the Rust side until the runtime
finalises the object (garbage collection, `deinit`, a finaliser), which may be much later. Call `wipe()` when the
wallet locks or management is done: it wipes the Rust side at once, in every language, and any later call on that
handle fails with `Wiped`. Dropping the reference is not a wipe. (Kotlin's generated `close()` and Dart's
`dispose()` release the handle too, but `wipe()` is the one that works the same everywhere and does not depend on
other references to the object.) A panic or a PIN change through another handle does not end sessions that are
already open: lock the wallet (and wipe its session) before showing the PIN screen, so the real profile is never
open while someone else types a PIN.

**PINs never as `String`.** A text field yields a `String`, which cannot be wiped. Read the digits into a byte array
as they are typed (a custom keypad, or the field's change callback appending to a buffer and clearing the field),
pass that array to `unlock`, and wipe it right after. The same for mnemonics: use `bip85MnemonicBytesFromSeed`, not
the `String` variant, for anything you keep.

Keep PINs and seeds as byte arrays, not strings: strings cannot be wiped on any of these platforms. This narrows what
a memory dump of a running app finds; it does not protect against an attacker who can read the app's memory while a
profile is open (A5, out of scope).

## 3. UI behaviour (R14)

- **The same UI for every profile.** A decoy is a complete wallet with its own settings, history and addresses. The
  "Security" screen must exist in a decoy and look the same; decoy management opens only through `open_admin`
  with the primary PIN entered again. Where to put that entry point is an open UX question: see
  [GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong). Check it with
  `package:duress/pin_scenario.dart` (`runPinScenario`) from the app's integration tests: it drives real, duress,
  wrong and panic PINs through the app's UI and checks that the decoy looks like the real wallet, that after a
  panic the real PIN is rejected exactly like a wrong one, and that the app's files and settings outside the vault
  do not depend on the open profile. The demo's `integration_test/duress_flow_test.dart` and `common.dart` show a
  Flutter driver (widget-type signature, state snapshot of the data directory). If the app keeps values outside the
  vault that change on their own, such as a `login_at` timestamp, pass their keys as `ignoreStateKeys` (simple
  globs, e.g. `['pref:*_at']`) instead of dropping them from the snapshot by hand; an ignored key must never encode
  which profile was opened. The report lines of the PIN scenario and the timing check contain no PIN values, but
  they name the PIN roles (real, duress, panic) and carry per-role timing: run them only on test vaults and keep
  the logs as test artifacts.
- **The keyboard must not learn PINs or the seed phrase.** Turn off suggestions, autocorrect and personalised
  keyboard learning (Android `IME_FLAG_NO_PERSONALIZED_LEARNING`; Flutter `enableIMEPersonalizedLearning: false`,
  `enableSuggestions: false`, `autocorrect: false`), otherwise the keyboard may remember and suggest the decoy or the
  real PIN. A PIN pad drawn by the app needs none of this.
  - **Jetpack Compose** never sets `IME_FLAG_NO_PERSONALIZED_LEARNING`, whatever the `KeyboardOptions` (password
    keyboard types and `SecureTextField` only turn autocorrect off). Add the flag yourself: wrap PIN and seed fields
    in `InterceptPlatformTextInput` and set it on `EditorInfo.imeOptions` after the original request has filled it:

    ```kotlin
    @Composable
    fun NoPersonalizedLearning(content: @Composable () -> Unit) = InterceptPlatformTextInput(
        interceptor = { request, next ->
            next.startInputMethod(object : PlatformTextInputMethodRequest {
                override fun createInputConnection(outAttributes: EditorInfo): InputConnection =
                    request.createInputConnection(outAttributes).also {
                        outAttributes.imeOptions =
                            outAttributes.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                    }
            })
        },
        content = content,
    )
    ```

  - **iOS** has no such flag. Use `SecureField` (UIKit: `isSecureTextEntry`) for PINs: the text is hidden and iOS
    replaces a third-party keyboard with the system one in secure fields. A seed field that must stay readable gets
    `.autocorrectionDisabled()` (UIKit: `autocorrectionType = .no`), and the app rejects custom keyboards, which could
    record what is typed, in `application(_:shouldAllowExtensionPointIdentifier:)` (return `false` for `.keyboard`).
    Apple does not document whether the system keyboard learns from such fields.
- **PINs of at least 6 digits** for every profile (real, decoy, panic). The default 750 ms minimum includes
  Argon2id and storage work. Slower operations take their full elapsed time (SPEC §10.2).
  The library does not enforce this (it accepts any non-empty PIN): check the length in the app before `create`,
  `addDecoy`, `addPanic` and every PIN change. Likewise keep `KdfConfig` and `minUnlockMs` at their defaults unless
  you measured (`docs/API.md`, "What the library leaves to the app").
- **Manual PIN confirmation** (an "OK" button), no automatic check on the N-th digit — otherwise PIN length reveals
  the profile.
- **The same unlock time.** The library already equalises timing (`min_unlock_duration`); do not add
  profile-dependent animations or network requests *before* the home screen is shown. Check it through the app's
  own unlock path with `package:duress/timing_check.dart` (`measureUnlockTiming`: Welch's t-test across real,
  duress, panic and wrong PINs, restoring a copy of the vault before every attempt); the demo's
  `integration_test/unlock_timing_test.dart` shows how, timed from the tap on "Unlock" to the result on screen. A
  pass rules out large differences, not small ones: with the default 30 samples per outcome and timestamps that
  move in screen frames (≈ 16 ms at 60 Hz), a difference of a few milliseconds can pass. Raise `samples` for a
  stronger check (|t| grows with the square root of the sample count).
- **Storage errors.** Preserve the vault and avoid automatic retries. An attempt may already be counted or a
  change may already be visible. Follow [I/O recovery](API.md#recovery-after-an-io-error).
- **"Vault unreadable" only after a fresh unlock.** `Corrupt` from `Session.save` or an `Admin` call can mean that
  the handle is stale (its slot changed through another handle: a PIN change, a removal, a panic), not that the file
  is damaged. Drop the handle and unlock again; offer restore or reset only when that fresh `unlock` returns
  `Corrupt`, otherwise a user who changed a decoy PIN on one screen can be walked into deleting a healthy vault.
- **After panic** the app shows the decoy immediately. Deleting the real profile's SDK files (already unreadable —
  the key disappeared with the slot) happens only in the background after that (R11).
- **Biometrics.** A fingerprint can be bound to one profile only, and under coercion the attacker will press the
  finger themselves. Recommendation: when a decoy is set up, disable biometrics or bind them to the decoy. If
  biometrics open the real profile, warn the user.
- **Recent-apps list:** `FLAG_SECURE` (Android) / blur when moving to the background (iOS), so a screenshot of the
  real profile does not stay in the task switcher.
- **Clipboard:** never copy the seed phrase; addresses only with auto-clear.
- **Notifications:** no amounts or transactions on the lock screen; the real profile's notifications must not
  arrive while a decoy is open.

## 4. OS backups

A backup restored after a panic brings the real profile back, so the vault and SDK files must never leave the
device. Keep them in a directory of their own and exclude **the directory**: the library replaces the vault file by
rename on every write (`<name>.tmp` → `<name>`, next to `<name>.lock`), so a flag set on the file itself is lost
after the first unlock. The demo does this with `<Application Support>/s/c7` (`demo/flutter/lib/main.dart`).

- Android: `android:allowBackup="false"` stops cloud and adb backup on every version. Android 12+ still performs
  device-to-device transfer, so also add `android:dataExtractionRules` that exclude the directory in both
  `<cloud-backup>` and `<device-transfer>` (`<exclude domain="file" path="s" />` for `files/s`; the demo's
  `res/xml/data_extraction_rules.xml`). If backup must stay on for other data, add `fullBackupContent` rules for
  Android 11 and older too. Check: `adb shell bmgr backupnow <package>` reports "Backup is not allowed".
- iOS: set `URLResourceValues.isExcludedFromBackup = true` on the directory (Application Support and Documents are
  backed up by default; Caches is not, but the system may purge it). Set it on every launch — it is cheap and
  survives app updates. The demo's end-to-end test checks the flag after the PIN scenario.

## 5. Network

The real and decoy profiles sync different addresses. If they sync at the same time, a node or provider sees both
sets from the same IP — which links the decoy to the real wallet. Sync only the open profile; use Tor if possible.

## 6. Seed backup and the risk of loss (G4)

- Before setting up a panic PIN — a mandatory warning: panic **destroys** the real profile on the device; recovery
  is only possible from the seed backup.
- A BIP-85 decoy (`bip85::derive_bip39`, Coldcard indexes) can be restored from the same backup, so the decoy needs
  no separate backup. The price: whoever later obtains the real seed can re-derive the decoy and prove it came from
  the real wallet. Offer an independent decoy seed (with its own backup) to users for whom that matters, and say so
  when offering BIP-85.
- Auto-wipe after N failed attempts (`max_attempts`) is disabled by default; enable it only after confirming a
  backup exists.

## 7. Limitations and advice worth telling the user

- **Turn the phone off before a checkpoint, a border, or anywhere it may be taken.** A phone that has not been
  unlocked since it was switched on keeps every app's data encrypted by its screen lock: the hardest state for any
  data extraction, and it costs nothing. Once the phone has been unlocked, its data is in a weaker state whatever the
  app does. Say this in the help text of the duress mode, next to how the decoy works.

- No protection against a forensic lab (A4) or malware on the device (A5).
- No help if the attacker knows the xpub or the expected balance (A3) — then only panic helps.
- Several processes or Flutter isolates may open the same vault file: `FileStorage` (`Vault.withFile(path, config)` in the
  bindings) takes a lock on `<name>.lock` for every read–change–write. Storage you implement yourself
  (`VaultStorage`) is locked only within the process by `Vault.withStorage`; if more than one process can reach it,
  use `Vault.withStorageAndLockFile(storage, lockPath, config)` with the same lock path in every process.
