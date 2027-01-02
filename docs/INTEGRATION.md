# Integrating into a wallet — checklist (R10, R13, R14)

[← All documentation](README.md)

> **For:** wallet developers, before shipping. **You get:** everything *outside* the library that the app must get
> right so it does not undo the protection.

**Contents:** [Device secret](#1-device-secret-r13) · [What to store, and where](#2-what-to-store-and-where) ·
[UI behaviour](#3-ui-behaviour-r14) · [OS backups](#4-os-backups) · [Network](#5-network) ·
[Seed backup](#6-seed-backup-and-the-risk-of-loss-g4) · [After a panic](#after-a-panic) ·
[Advice for users](#7-limitations-and-advice-worth-telling-the-user)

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

**Android.** An HMAC key in the Android Keystore (StrongBox when available); the secret is an HMAC of a fixed label.
The function takes the vault file, because **a key may be generated only while no vault exists**:

```kotlin
class DeviceKeyMissing : Exception("a vault exists, but its device key was not found")

object DeviceSecret {
    private const val ALIAS = "c7"  // neutral name: no "duress"/"decoy"

    // @Synchronized: generating under an alias that already exists REPLACES the key. Two first calls at once
    // (background threads, several isolates) would each generate, and a vault created in between would be sealed
    // to a key that no longer exists — every PIN would then return Corrupt.
    @Synchronized
    fun get(vaultFile: File): ByteArray {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        // Not containsAlias(): it also returns false when the Keystore call itself failed. getKey() returns null for
        // a missing key and throws for most other problems; let those exceptions out.
        if (ks.getKey(ALIAS, null) == null) {
            if (vaultFile.exists()) throw DeviceKeyMissing()  // a new key could never open this file
            generate()
        }
        // The HMAC comes from the key that is in the Keystore now, after any generation.
        val mac = Mac.getInstance("HmacSHA256").apply { init(ks.getKey(ALIAS, null)) }
        return mac.doFinal("duress/v1/device-secret".toByteArray())  // 32 bytes
    }

    private fun generate() {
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

    // True if the phone keeps the key in software only, as the system reports it. Call it after get().
    @Synchronized
    fun isSoftwareOnly(): Boolean {
        val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(ALIAS, null) as SecretKey
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return if (Build.VERSION.SDK_INT >= 31) info.securityLevel == KeyProperties.SECURITY_LEVEL_SOFTWARE
        else @Suppress("DEPRECATION") !info.isInsideSecureHardware
    }
}
```

**Check where the key lives.** Call `isSoftwareOnly()` when the vault is created. If it is true, warn the user, before
decoys are offered, that someone who copies the phone's storage may be able to guess the PINs elsewhere. Do not
require StrongBox: many phones have only a TEE (three of the four this project measured), and a TEE key does not
leave with a copy of the storage either. The answer is what the system reports, so it proves nothing on a modified system. It is the same
for every profile; show the warning in all of them or only during setup, and do not log it. The key stays in hardware,
but the secret made with it does not: the app holds those 32 bytes in memory while it uses the vault. The library sees
only the bytes and cannot check where they came from.

`@Synchronized` covers every thread of the process. If the app runs code in several processes (`android:process`),
fetch the device secret in one of them only.

Losing this key loses **every** profile at once: `load` returns `Corrupt` for every PIN (documented, not silent,
but the user must restore from the seed backup). So:

- Do not call `setUserAuthenticationRequired(true)`. Such a key is invalidated when the user removes the screen lock
  or (with the default `setInvalidatedByBiometricEnrollment(true)`) enrols a new fingerprint, and the vault cannot
  be opened any more. The PIN already gates the vault.
- Never generate a key while a vault file exists, and never delete the alias on an error. A new key makes the old
  file unreadable for good, even if the error had passed a second later.
- **The vault is lost on this device** only if `KeyPermanentlyInvalidatedException` is thrown, or if the key is
  missing while the vault file exists (`DeviceKeyMissing` above) and is still missing after the phone was restarted.
  Only then offer the restore flow.
- **Every other exception may pass**, `UnrecoverableKeyException` included: the Keystore service can be busy or
  restarting. Keep the file and the key, say "Try again, or restart the phone", and offer no reset on that screen.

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
>   nothing about decoys. The demo does this (`EarlierRecipe` in `AppDelegate.swift`).
> - The user creates a new vault from the seed backup and sets up any decoys and panic PINs again. Delete the old file
>   and the old Keychain item only after the user has confirmed having the backup and the new vault works.
> - A copy of the old file and item taken earlier can still be attacked. If that may have happened, the funds belong
>   in a wallet with a new seed.

`SecureEnclave.isAvailable` tells which recipe a device can use. If it is false, only the option below is left: give the
same warning as for a software key on Android.

A simpler and weaker option is 32 random bytes in the Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
(not included in backups and not moved to another device). Whoever extracts that item from the phone has the secret.

Create either item once, under a lock (`NSLock`), and never overwrite it: if `SecItemAdd` returns
`errSecDuplicateItem`, another caller stored one first, so load and use that one and drop the new key or bytes.
Otherwise two first calls at once can end up with different secrets.

**Never create either item while a vault file exists:** a new one could never open that file. If the read returns
`errSecItemNotFound`, report that the device key is missing; pass on any other Keychain error, which may be temporary.
The demo's `DeviceSecret` in `demo/flutter/ios/Runner/AppDelegate.swift` does all of this with either item, and reports
a missing one to Flutter as `device_secret_missing`.

The device secret is **the same for all profiles** and does not depend on the PIN — its existence says nothing about
decoys.

## 2. What to store, and where

| What | Rule |
| --- | --- |
| Vault file | One neutral name (e.g. `files/s/c7`), created on first launch even without decoys — then its presence means nothing. In a directory of its own that is excluded from OS backups (§4). Two names next to it belong to the library: `<name>.lock` and `<name>.tmp`. Store nothing under them (every write deletes `<name>.tmp`, whatever it is), and **never delete `<name>.lock`**, not even in a reset: the lock belongs to the opened file, so after a deletion two users of the vault can hold "the" lock at once and overwrite each other |
| Wallet settings (currency, language, network, account list) | **Only** in the profile's `settings`. No `isDuressEnabled`, number of PINs or "last opened profile" in SharedPreferences / UserDefaults |
| Small per-profile state (reminders, tutorial progress, alert switches, which features were used) | In the profile's `settings` as well, not in a preference file or database per profile. A decoy's own file appears the first time the decoy saves anything, so two copies of the app's data, taken before and after, show that a second wallet was used. `settings` is re-encrypted with every write of the vault and never changes the file's size. Mind the limit: `secret` and `settings` together hold at most 3,948 bytes (SPEC §3.1) |
| SDK databases (BDK SQLite, Zcash cache, Monero wallet files) | Name via `session.blob_name("bdk.sqlite")`, encrypt contents with `session.blob_key()`. The same number and roughly the same size of files for every profile; write them in random order (R10, R12). The names say nothing, but their **number** does: three files per profile make 3, 6 or 9 names. A decoy that fits in `settings` needs no files at all. Never delete a file because the open session cannot name it (§3, "After a panic PIN") |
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
yours to wipe. The Argon2id working memory, which holds state derived from the PIN, is wiped by the core itself, also
without the zeroing allocator (since alpha.11; before, only the zeroing allocator wiped it). The arrays your code
receives or passes in are copies the platform owns, and only the app can clear them. Hold them as briefly as possible
and overwrite them when done:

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
other references to the object.) `wipe()` waits for a call that is still running on the same handle, for example a PIN
change with its Argon2id, so clear the screen first and call it off the UI thread. A panic or a PIN change through
another handle does not end sessions that are already open: lock the wallet (and wipe its session) before showing the
PIN screen, so the real profile is never open while someone else types a PIN. For a PIN prompt inside the open wallet
see §3.

**Locking also means letting go of the `Vault`.** A `Vault` object keeps the file's outer key and the Argon2id secret,
both derived from the device secret. Together with a copy of the file they allow offline guessing of the PIN. Create
the `Vault` for the operation and call `vault.wipe()` afterwards (Kotlin `close()` or `use { }` and Dart `dispose()`
release the object as well); creating one is cheap. An open `Session` keeps working without it, and holds the same keys until
its `wipe()`.

**Dart: handles stay in their isolate.** Never send a `Vault`, `Session` or `Admin` through a `SendPort` or return one
from `Isolate.run`: Dart refuses it with an exception, also when a closure captures such a variable by accident.
Send plain data instead. In an isolate that ends, call `wipe()` and `dispose()` first: the bindings' finalisers do not
run once an isolate has ended, so the open profile would stay in native memory until the app exits.

**PINs never as `String`.** A text field yields a `String`, which cannot be wiped. Read the digits into a byte array
as they are typed (a custom keypad, or the field's change callback appending to a buffer and clearing the field),
pass that array to `unlock`, and wipe it right after. The same for mnemonics: use `bip85MnemonicBytesFromSeed`, not
the `String` variant, for anything you keep.

Keep PINs and seeds as byte arrays, not strings: strings cannot be wiped on any of these platforms. This narrows what
a memory dump of a running app finds; it does not protect against an attacker who can read the app's memory while a
profile is open (A5, out of scope).

## 3. UI behaviour (R14)

- **The same UI for every profile, and for a wallet without a decoy.** A decoy is a complete wallet with its own
  settings, history and addresses. The "Security" screen must exist in a decoy and look the same. Compare every screen
  with an install that has no hidden profile, not only with the real profile of the same vault: someone with nothing to
  hide can open every setting with their PIN, so a setting that a decoy refuses or hides gives the decoy away.
- **Management reveals a decoy unless you design for it.** `open_admin` accepts only the real PIN. On any screen that
  needs it (hidden wallets, auto-wipe, "Change PIN" in format v1) the PIN of a wallet without a decoy works and the PIN
  of a decoy is refused. [GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong) describes the
  options and what each costs.
- **PIN prompts inside an open wallet** (confirm a payment, show the seed). `unlock(pin)` is the only check there is,
  and it does everything an unlock does: **a panic PIN typed at this prompt wipes the real wallet.** One rule, the same
  in every profile:
  - the PIN opens the profile that is already open: go on. Compare a neutral value, for example
    `blobName("prompt")` of both sessions, and `wipe()` the new session;
  - `InvalidPin`: show "Wrong PIN" and stay;
  - anything else (another profile opened, or any other error): wipe both sessions, clear the UI and go to the lock
    screen without an explanation, whichever PIN it was. Never call it a wrong PIN and never return to the open wallet:
    after a panic PIN that would leave the real wallet on screen, although it is already gone from the phone.

  `openAdmin(pin)` has the same side effect but answers a decoy or panic PIN with `InvalidPin`, so the app cannot tell
  what happened. Lock the open wallet before you ask for the PIN of a management screen, and return to the lock screen
  after every refusal.
- **Lock when the app leaves the foreground.** Otherwise whoever takes the phone, or opens the app from the app
  switcher, is in the profile that was open last. On Android `onStop`, on iOS the scene phase `background`, in Flutter
  `AppLifecycleListener` with `onHide`: wipe the session, release the `Vault`, clear the UI, half-typed PINs and open
  dialogs, and throw away the result of an unlock that is still running (wipe the session it returns). Also lock after
  a few minutes without a touch. The rule and the delay are the same in every profile.
- **Check the UI** with `package:duress/pin_scenario.dart` (`runPinScenario`) from the app's integration tests: it
  drives real, duress, wrong and panic PINs through the app's UI and checks that the decoy looks like the real wallet,
  that after a panic the real PIN is rejected exactly like a wrong one, and that the app's files and settings outside
  the vault do not depend on the open profile. The demo's `integration_test/duress_flow_test.dart` and `common.dart`
  show a Flutter driver (widget-type signature, state snapshot of the data directory). If the app keeps values outside
  the vault that change on their own, such as a `login_at` timestamp, pass their keys as `ignoreStateKeys` (simple
  globs, e.g. `['pref:*_at']`) instead of dropping them from the snapshot by hand; an ignored key must never encode
  which profile was opened. Give `persistentState` the names, sizes and hashes of all files, caches included; only
  the vault file counts by size alone. The scenario does not see the Keychain or Keystore, shared storage, servers, or
  what was written while the vault was set up. Pass `restart` to find a panic that lives only in memory, and
  `baseline` and `baselineState` from an install without a decoy to find features that a decoy switches off. State that
  the first unlock of any profile writes fails the check unless `baselineState` has it too. Give the currency, language
  and network that the open wallet shows as `ScenarioScreen.settings`: a decoy left at the app's defaults then fails.
  The report
  lines of the PIN scenario and the timing check contain no PIN values, but they name the PIN roles (real, duress,
  panic) and carry per-role timing: run them only on test vaults and keep the logs as test artifacts.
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
  The vault does not enforce this (it accepts any non-empty PIN): check the length in the app before `create`,
  `addDecoy`, `addPanic` and every PIN change, for example with [`checkPins`](API.md#checking-new-pins). It also
  reports PINs that are easy to guess (123456, 121212, dates) as a warning. Likewise keep `KdfConfig` and
  `minUnlockMs` at their defaults unless
  you measured (`docs/API.md`, "What the library leaves to the app").
- **"Change PIN" in every profile (v2 preview).** If any profile offers it through `Session.changePin`, every profile
  must offer it, with the same screens. Offer it only in vaults that were migrated right after creation; a v1 vault,
  whatever PIN was typed, shows no such entry. Show one message for every refusal (`PinInUse` and `PinChangeLimit`), in
  every profile, for example "This PIN cannot be used now". Never say that a limit was reached or why, never show a
  remaining count, and do not tell the user to unlock with another PIN. The limit is 5 changes, for the decoys together
  between two primary unlocks and for the real profile in each session, so do not call it on your own (for example to
  test a PIN). See
  [API.md](API.md#pin-changes-from-a-session).
- **A panic PIN must not be a typing error away from another PIN.** Nothing asks for confirmation, by design, so a
  mistyped real PIN that happens to be the panic PIN wipes the wallet. Before `create`, `addDecoy`, `addPanic` and
  every admin PIN change, pass the PINs that were just typed to [`checkPins`](API.md#checking-new-pins) and refuse
  them if any problem is `blocking`. A panic PIN must be at least three typing errors (a wrong, missing, extra or
  swapped digit) away from the real PIN and every decoy PIN, and neither may begin with the other. The function knows
  only the PINs it gets: `addPanic` itself checks nothing but equality. For a decoy PIN set up earlier, ask for it
  again or remind the owner. Ask for every new PIN twice. When the real or a decoy PIN changes later, the app cannot
  compare it with the panic PIN, so show the rule again.
- **Manual PIN confirmation** (an "OK" button), no automatic check on the N-th digit — otherwise PIN length reveals
  the profile.
- **The same unlock time.** The library already equalises timing (`min_unlock_duration`); do not add profile-dependent
  animations or network requests *before* the home screen is shown. Check it through the app's own unlock path with
  `package:duress/timing_check.dart` (`measureUnlockTiming`: Welch's t-test across real, duress, panic and wrong PINs,
  restoring a copy of the vault before every attempt); the demo's `integration_test/unlock_timing_test.dart` shows
  how, timed from the tap on "Unlock" to the result on screen. Type the PIN in `prepare`, outside the measured part:
  the jitter of typing hides a real difference. A pass rules out large differences, not small ones: with the default
  30 samples per outcome and timestamps that move in screen frames (≈ 16 ms at 60 Hz), a difference of a few
  milliseconds can pass. Raise `samples` for a stronger check (|t| grows with the square root of the sample count).
- **Storage errors.** Preserve the vault and avoid automatic retries. An attempt may already be counted or a
  change may already be visible. Follow [I/O recovery](API.md#recovery-after-an-io-error).
- **A full phone opens nothing.** Every attempt writes the counter before the PIN is checked. If the storage refuses
  that write, for example because the disk is full, no PIN opens anything and **a panic PIN wipes nothing**. On the
  lock screen show one fixed text for `Io`, the same for every PIN and without the error's message, such as "Not
  enough free space. Free some space and enter your PIN again." Tell the owner when they set up a panic PIN: after an
  error on the lock screen, assume that nothing was wiped. Optional: every install keeps a spare file of about 64 KB
  next to the vault and deletes it when an unlock fails with `Io`, so that the owner's next try has room for its
  writes.
- **"Vault unreadable" only after a fresh unlock.** `Corrupt` from `Session.save` or an `Admin` call can mean that
  the handle is stale (its slot changed through another handle: a PIN change, a removal, a panic), not that the file
  is damaged. Drop the handle and unlock again; offer restore or reset only when that fresh `unlock` returns
  `Corrupt`, otherwise a user who changed a decoy PIN on one screen can be walked into deleting a healthy vault.
- **`UnsupportedVersion` after an app downgrade.** A newer version of the app wrote the vault. Nothing is damaged: say
  "Update the app", keep the file and offer no restore or reset.
- **After a panic PIN** the app shows the decoy immediately and cleans nothing up. The real profile's SDK files are
  already unreadable, because their key disappeared with the slot. The app cannot tell a decoy session from a session
  after a panic: files that the open session cannot name may belong to a real wallet that is still alive, so never
  delete them for that reason.
- **Biometrics.** A fingerprint can be bound to one profile only, and under coercion the attacker will press the
  finger themselves. A switch that is missing or refuses to turn on only when a decoy exists shows that there is one. So
  offer the same switch with the same result in every profile, or offer no biometrics to anyone:
  - bind the fingerprint to the profile that is open when it is switched on, and let it run the normal `unlock` with
    that profile's PIN, kept (padded to a fixed length) under a neutral Keystore/Keychain key that needs the finger;
  - when the owner creates a decoy while the real profile has biometrics, move them to the decoy and tell the owner;
  - only the real profile may refuse the switch, and only while a decoy exists. Nobody but the owner can see that;
  - replace or delete the stored PIN when that profile's PIN changes or the profile is removed.
- **Background features** (widget, balance alerts, reminders) exist in every profile and work the same way there. While
  the app is locked they show nothing about any profile, for every user: a widget with the real balance next to an open
  decoy reveals the real wallet, and a widget that stops working in a decoy reveals the decoy.
- **Recent-apps list:** `FLAG_SECURE` (Android) / blur when moving to the background (iOS), so a screenshot of the
  real profile does not stay in the task switcher.
- **Clipboard and share sheet:** never copy or share the seed phrase; addresses only, on the clipboard with auto-clear.
- **Notifications:** no amounts or transactions on the lock screen; the real profile's notifications must not
  arrive while a decoy is open. A **push subscription** on a server keeps sending for the real addresses after a panic
  and while a decoy is open: subscribe only the open profile, or send pushes without content.
- **The app's own backups** (cloud, export files) are not covered by §4. Keep "last backup" and the backup's name in
  the profile's `settings`; a cloud folder with two wallets shows the second one.
- **One vault per app.** One vault file per wallet shows how many wallets there are, and a panic PIN acts on one file
  only.
- **Screen readers** read what is under a lock overlay unless the app removes it from the accessibility tree. Remove
  the wallet's screens when the app locks instead of covering them, and never give a profile a spoken name such as
  "decoy".
- **A decoy nobody uses looks like one.** When creating it, copy language, currency, theme and node settings from the
  real profile, advise the owner to open it from time to time, and show no "last opened" or "last synced" date.
- **A decoy needs real money and real history.** Tell the owner to put a small amount in it well before it is needed
  and to use it now and then. **Never fund it from the real wallet**, and never send change or a refund between the
  two: the payment links both on the blockchain for good. Money bought or received separately does not. Do not draw
  invented transactions: anyone can compare the addresses with the blockchain. The app can remind the owner of this
  when the decoy is made, but must store no "decoy funded" flag.

### Before a border or a checkpoint

The library has no travel mode, and an app should not store one: a "travel mode is on" flag proves that there is
something to hide. Changing the real PIN gives the same effect without a trace that depends on it:

1. Before the trip the owner changes the real PIN (`changePrimaryPin`) to a long random number, 16 digits or more, and
   keeps it somewhere that does not cross the border, or with someone they trust. The short PIN from then on is a
   wrong PIN like any other. Only the decoy PIN is carried.
2. After the trip they change it back.

A long PIN also makes guessing far slower if the phone is copied together with the use of its device key. Digits only,
so that it fits the same PIN field as every other PIN. Say this on the screen that offers it:

- Losing the long PIN loses the real profile on this phone. Check the recovery phrase first.
- With auto-wipe on, the old PIN typed out of habit counts as a wrong PIN, and the decoy PIN does not reset the count.
  Turn auto-wipe off for the trip.
- Compare the new PIN with the panic PIN again (`checkPins`), on the way out and on the way back.
- It does not help an owner who knows the long PIN and is forced to say it. Old copies of the file still open with the
  old PIN.
- The strongest and cheapest step stays: turn the phone off before the checkpoint (§7).

The screen belongs with the management functions, which need the real PIN and so are refused in a decoy
([GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong)). In a v2 vault `Session.changePin`
works in every profile and does not have this problem.

### Testing the experimental v2 migration

This checks the migration call. An app migrates only new vaults, right after `create` (see
[API.md](API.md#experimental-v2)); a later upgrade would work without decoys and fail in a decoy.

Use disposable data and matching [preview builds](API.md#experimental-v2). Check that all app
processes and storage adapters accept both file sizes before requesting the one-way upgrade.
After migration, restart the app and check profile settings and access to existing blob files.
Rotate a test decoy PIN and verify the new PIN after another restart. Use a separate fixture for
panic and auto-wipe checks. Record recovery results for interruptions before and after replacement.
Close stale handles on `InvalidPin` during rotation and reopen before deciding what persisted.
Check that the sixth PIN change since the last primary unlock shows the same message in the real and the decoy
profile, and that a test vault made by an earlier preview build is recreated (its 16,925-byte file is `Corrupt`).

## 4. OS backups

A backup restored after a panic brings the real profile back, so the vault and SDK files must never leave the
device. Keep them in a directory of their own and exclude **the directory**: the library replaces the vault file by
rename on every write (`<name>.tmp` → `<name>`, next to `<name>.lock`), so a flag set on the file itself is lost
after the first unlock. The demo does this with `<Application Support>/s/c7` (`demo/flutter/lib/main.dart`).

- Android: put the directory in `context.noBackupFilesDir`, which the system leaves out of backups and transfers. For
  a vault in `filesDir`, and for the SDK's files, set the rules: `android:allowBackup="false"` stops cloud and adb backup on every version. Android 12+ still performs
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
  is only possible from the seed backup. Funds that the seed backup restores are safe. Anything else in the wallet is
  gone.
- **Do not turn the panic PIN on until the user has proved that the backup exists.** A warning and an "I have a backup"
  checkbox are not enough: a user without a backup loses the money at the first panic, or at the first panic PIN
  typed by mistake. The library cannot check this, so `addPanic` must be unreachable in your app until the check
  passes:
  - after `openAdmin(realPin)`, ask for a few words of the *real* wallet's recovery phrase at random positions, for
    example words 3, 7 and 11, and compare them with the phrase in the real profile. Do not show the phrase on this
    screen or offer words to choose from;
  - on a wrong word, leave the panic PIN off, ask for other positions and offer to make the backup now;
  - repeat the check each time a panic PIN is added. The paper may have been lost since the wallet was created;
  - if the wallet uses a BIP-39 passphrase, ask for it too: the words alone do not restore that wallet. A wallet
    without a recovery phrase needs an equivalent test of whatever restores it;
  - treat the typed words like the seed: no keyboard learning, screenshots, logs or clipboard (§3), and wipe them after
    the comparison. Keep no "backup confirmed" flag outside the vault (§2).

  A few correct words show that the user has the phrase at hand, not that the whole copy is right. Recommend a full
  test restore on another device before relying on the panic PIN. Use the same check before turning on auto-wipe.
- **Warn about the legal risk on the same screen, before the user turns the panic PIN on.** The library
  cannot show it; your app has to. In some countries, erasing data while officials search or seize a phone may be a
  crime. In the United States a traveller was charged with destroying property to prevent its seizure, after border
  officers entered a code that, prosecutors allege, wiped the phone. The traveller has pleaded not guilty, and no
  ruling was known in August 2026 ([Freedom of the Press Foundation](https://freedom.press/digisec/blog/protester-targeted-by-doj-over-phone-wiping-duress-passcode/),
  [UNC School of Government](https://nccriminallaw.sog.unc.edu/2026/08/03/giving-police-a-duress-code-instead-of-a-passcode-to-a-phone/)).
  Keep the panic PIN optional and off by default. A possible text: "Using this PIN erases your real wallet from this
  phone. In some countries, erasing data during a search can be a crime. Check the law where you live and travel." This
  is general information, not legal advice; have the wording reviewed for the countries you serve.
- **List what the seed does not restore in your wallet:** Lightning channel state, ecash tokens, imported private
  keys, multisig descriptors, a BIP-39 passphrase, labels. Both the profile and the key of its SDK files are destroyed.
  If the wallet holds any of these with value, keep a separate backup of it that the user has confirmed, or offer
  neither a panic PIN nor auto-wipe.
- A BIP-85 decoy (`bip85::derive_bip39`, Coldcard indexes) can be restored from the same backup, so the decoy needs
  no separate backup. The price: whoever later obtains the real seed can re-derive the decoy and prove it came from
  the real wallet. Offer an independent decoy seed (with its own backup) to users for whom that matters, and say so
  when offering BIP-85.
- Auto-wipe after N failed attempts (`max_attempts`) is disabled by default; enable it only after the
  backup check above. **It does not go well with decoys.** The library counts wrong PINs since the last unlock with the
  *real* PIN; opening a decoy does not reset the count. This has two effects:
  - an owner who uses the decoy for weeks loses the real wallet through ordinary typing errors, even with a successful
    unlock after each one. After a panic nothing resets the count, so in the end the decoy is wiped too;
  - someone who enters a wrong PIN and the given PIN in turns never gets a wipe in a wallet without a decoy. With a
    decoy or panic PIN everything is wiped in round N, which proves that there was another profile.

  The library allows the combination; whether to offer it is your decision. We recommend offering auto-wipe or decoys,
  not both at once. If you allow both, put these two effects next to the setting, in the management screen where only
  the owner reads them.

### After a panic

After a panic the vault file is still there, without a real profile. `create` returns
`AlreadyInitialized`, `openAdmin` returns `InvalidPin` for every PIN, and nothing resets the attempt counter any more.
The way back is a new vault. Give the app one action, **"Erase this wallet and set up again"**, that exists, looks and
works the same in every profile and in every install. A "Restore your real wallet" entry that appears only after a
panic would tell an inspector what happened. The action:

1. asks for the PIN of the open profile (the prompt rule in §3) and for a confirmed backup of *that* profile. The text
   says that everything this app keeps on the phone will be erased, in every profile: in a decoy the action also erases
   a real wallet that still exists;
2. stops background work that uses the vault and wipes every session;
3. calls `Vault.delete()`, which waits for an operation still running and keeps `<name>.lock` (§2), and then deletes all
   SDK files of all profiles. With storage of your own it calls your
   `VaultStorage.delete`; never remove the bytes yourself, or an unlock still running writes the erased vault back. The
   vault goes first: if the app is killed in between, only unreadable files are left. The device key can stay;
4. runs the first launch again.

After an auto-wipe no PIN opens anything, a decoy's included, and `create` still returns `AlreadyInitialized`. For that
case, and for a forgotten PIN, the lock screen needs the same action without a PIN ("Forgot your PIN?"), also in every
install, with the same warning.

Advice for the owner: if the attacker may come back, restore the *decoy's* recovery phrase on this phone under the PIN
that was given, and the real wallet on another device. The result is an ordinary wallet without hidden profiles.

## 7. Limitations and advice worth telling the user

- **Turn the phone off before a checkpoint, a border, or anywhere it may be taken.** A phone that has not been
  unlocked since it was switched on keeps every app's data encrypted by its screen lock: the hardest state for any
  data extraction, and it costs nothing. Once the phone has been unlocked, its data is in a weaker state whatever the
  app does. Say this in the help text of the duress mode, next to how the decoy works.

- **A duress PIN is meant for someone who sees the wallet for the first time.** It does not convince someone who has
  already seen the real one. Someone who only saw the owner type a PIN proves nothing when it no longer works: it may
  have been changed since.
- **The app itself shows that it has this feature.** The names of the library, its package and its functions are in the
  installed app (`duress_ffi`), and your store page or help text may say so too. What the vault hides is whether *this*
  user has a second profile, not that the app supports one.
- No protection against a forensic lab (A4) or malware on the device (A5).
- No help if the attacker knows the xpub or the expected balance (A3) — then only panic helps.
- Several processes or Flutter isolates may open the same vault file: `FileStorage` (`Vault.withFile(path, config)` in the
  bindings) takes a lock on `<name>.lock` for every read–change–write. Storage you implement yourself
  (`VaultStorage`) is locked only within the process by `Vault.withStorage` (in Dart each isolate builds
  its own vault on it, see [API.md](API.md#vault)); if more than one process can reach it,
  use `Vault.withStorageAndLockFile(storage, lockPath, config)` with the same lock path in every process.
